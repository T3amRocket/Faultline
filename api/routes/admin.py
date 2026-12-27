"""Accounts, settings, the audit log, analytics and health."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import date, datetime, time, timedelta
from statistics import median
from typing import Annotated, Any, Literal

import httpx
from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import AfterValidator, Field

from api.access import App, Me, Strict, need
from api.backend import Backend
from api.notify import CHANNELS, SECRETS, configured
from api.people import Person, create_user, now_ms, public
from api.routes.incidents import like
from api.routes.plant import detection
from api.security import new_password
from common.events import TECHNIQUES
from common.service import folder_size

router = APIRouter()
Role = Literal["operator", "analyst", "engineer", "admin"]
Roles = Annotated[list[Role], Field(min_length=1, max_length=4), AfterValidator(lambda r: sorted(set(r)))]


def web_address(text: str) -> str:
    """Refuse what the sender cannot use. Otherwise only the first real alert would find out."""
    try:
        url = httpx.URL(text)
        usable = bool(url.host) and (url.port is None or 1 <= url.port <= 65535)
    except httpx.InvalidURL:
        usable = False
    if text and not usable:
        raise ValueError("this is not a complete web address")
    return text


def port(text: str) -> str:
    if not 1 <= int(text) <= 65535:
        raise ValueError("a port is a number from 1 to 65535")
    return text


class NewUser(Strict):
    username: str = Field(pattern=r"^[A-Za-z0-9._-]{2,40}$")
    name: str = Field(min_length=1, max_length=80)
    roles: Roles


class UserChange(Strict):
    name: str | None = Field(None, min_length=1, max_length=80)
    roles: Roles | None = None
    active: bool | None = None


class SettingsChange(Strict):
    telegram_token: str | None = Field(None, pattern=r"^$|^\d+:[A-Za-z0-9_-]{20,}$")
    telegram_chat: str | None = Field(None, max_length=60)
    webhook_url: Annotated[str, Field(max_length=500, pattern=r"^$|^https?://[^\s]+$"),
                           AfterValidator(web_address)] | None = None
    webhook_secret: str | None = Field(None, max_length=200)
    syslog_host: str | None = Field(None, max_length=200, pattern=r"^$|^[A-Za-z0-9.:-]+$")
    syslog_port: Annotated[str, Field(pattern=r"^\d{1,5}$"), AfterValidator(port)] | None = None
    min_severity: Literal["warning", "critical"] | None = None


# ------------------------------------------------------------------ accounts

@router.get("/users")
async def users(app: App, me: Person = need("users.manage")) -> list[dict[str, Any]]:
    return [public(r) for r in app.db.all("SELECT * FROM users ORDER BY username")]


@router.post("/users")
async def add_user(body: NewUser, app: App, me: Person = need("users.manage")) -> dict[str, Any]:
    """The first password is shown once. The person has to replace it at the first login."""
    password = new_password()
    hashed = await app.hash(password)
    try:
        create_user(app.db, body.username, body.name, list(body.roles), hashed, must_change=True)
    except sqlite3.IntegrityError:
        raise HTTPException(409, "This username is taken.") from None
    app.record(me, "Account created", f"{me.username} created {body.username} ({', '.join(body.roles)}).", kind="account")
    return {"ok": True, "password": password}


@router.patch("/users/{number}")
async def change_user(number: int, body: UserChange, app: App, me: Person = need("users.manage")) -> dict[str, Any]:
    old = app.db.one("SELECT * FROM users WHERE id = ?", number)
    if old is None:
        raise HTTPException(404, "There is no such account.")
    name, roles = body.name or old["name"], json.dumps(list(body.roles)) if body.roles else old["roles"]
    active = old["active"] if body.active is None else int(body.active)
    with app.db.transaction():
        app.db.run("UPDATE users SET name = ?, roles = ?, active = ? WHERE id = ?", name, roles, active, number)
        admins = [r for r in app.db.all("SELECT roles FROM users WHERE active = 1") if "admin" in json.loads(r["roles"])]
        if not admins:
            raise HTTPException(409, "At least one active admin must remain.")
    if not active or roles != old["roles"]:  # the new rights count from the next login
        app.end_sessions("user_id = ?", number)
    app.record(me, "Account changed", f"{me.username} changed {old['username']}: name {name!r}, roles "
               f"{', '.join(json.loads(roles))}, {'active' if active else 'switched off'}.", kind="account")
    return {"ok": True}


@router.post("/users/{number}/reset")
async def reset_user(number: int, app: App, me: Person = need("users.manage")) -> dict[str, Any]:
    """For someone who lost the password or the phone: a new first password, and two-factor off."""
    row = app.db.one("SELECT username FROM users WHERE id = ?", number)
    if row is None:
        raise HTTPException(404, "There is no such account.")
    password = new_password()
    hashed = await app.hash(password)
    app.db.run("UPDATE users SET password = ?, must_change = 1, totp_on = 0, totp_secret = NULL WHERE id = ?", hashed, number)
    app.db.run("DELETE FROM login_failures WHERE name_tag = ?", app.vault.tag(row["username"]))
    app.end_sessions("user_id = ?", number)
    app.record(me, "Account reset", f"{me.username} reset the password and two-factor login of {row['username']}.",
               kind="account")
    return {"ok": True, "password": password}


# ------------------------------------------------------------------ settings

@router.get("/settings")
async def settings(app: App, me: Person = need("settings.manage")) -> dict[str, Any]:
    """Secrets are never sent back. The page only learns whether they are set."""
    s = app.notifier.settings.all()
    shown = {k: v for k, v in s.items() if k not in SECRETS} | {f"{k}_set": bool(s[k]) for k in SECRETS}
    shown["webhook_host"] = httpx.URL(s["webhook_url"]).host  # enough to recognise it
    return {"settings": shown, "channels": {c: {"on": configured(s, c), "last": app.notifier.last.get(c)} for c in CHANNELS}}


@router.put("/settings")
async def save_settings(body: SettingsChange, app: App, me: Person = need("settings.manage")) -> dict[str, Any]:
    changes = body.model_dump(exclude_none=True)
    app.notifier.settings.save(changes)
    app.record(me, "Settings changed", f"{me.username} changed: {', '.join(changes) or 'nothing'}.", kind="settings")
    return {"ok": True}


@router.post("/settings/test/{channel}")
async def test_channel(channel: Literal["telegram", "webhook", "syslog"], app: App,
                       me: Person = need("settings.manage")) -> dict[str, Any]:
    s = app.notifier.settings.all()
    if not configured(s, channel):
        raise HTTPException(409, "Fill in and save this channel first.")
    result = await app.notifier.send(channel, {"kind": "test", "title": "Test message", "time_ms": now_ms()}, s)
    app.record(me, "Notification tested", f"{me.username} tested {channel}: {result['message']}", kind="settings")
    return result


@router.get("/audit")
async def audit(app: App, before: int = Query(2**53, ge=1), search: str = Query("", max_length=60),
                me: Person = need("audit.read")) -> list[dict[str, Any]]:
    """What people did. These records are part of the evidence chain, so changing one shows."""
    rows = app.db.all("SELECT body FROM events WHERE stream = 'api' AND seq < ? AND title || ' ' || user || ' ' || "
                      "(body ->> 'message') LIKE ? ESCAPE '\\' ORDER BY seq DESC LIMIT 100", before, like(search))
    keep = ("seq", "time_ms", "user", "title", "message", "severity", "hash")
    return [{k: e.get(k, "") for k in keep} for e in (json.loads(r["body"]) for r in rows)]


# ------------------------------------------------------------------ analytics

@router.get("/analytics")
async def analytics(_: Me, app: App, days: int = Query(7, ge=1, le=90)) -> dict[str, Any]:
    """Counts from the real records. Nothing here is estimated or filled in."""
    # Whole days of this computer's own clock, which is also the clock of the person who looks at them.
    first = date.today() - timedelta(days - 1)
    since = round(datetime.combine(first, time.min).timestamp() * 1000)
    events = app.db.all("SELECT time_ms, action, rule, severity, technique, title FROM events WHERE stream = 'proxy' "
                        "AND type IN ('alert', 'response') AND severity <> 'info' AND time_ms >= ?", since)
    per_day = {str(first + timedelta(i)): {"blocked": 0, "contained": 0, "warned": 0} for i in range(days)}
    rules: dict[str, dict[str, Any]] = {}
    techniques: dict[str, dict[str, Any]] = {
        t: {"id": t, "name": name, "count": 0, "last_ms": None} for t, name in TECHNIQUES.items()}
    for e in events:
        day = per_day.get(str(datetime.fromtimestamp(e["time_ms"] / 1000).date()))
        kind = {"blocked": "blocked", "contained": "contained"}.get(e["action"], "warned")
        if day:
            day[kind] += 1
        if e["rule"]:
            rule = rules.setdefault(e["rule"], {"rule": e["rule"], "title": e["title"], "count": 0})
            rule["count"] += 1
        if e["technique"] in techniques:
            techniques[e["technique"]]["count"] += 1
            techniques[e["technique"]]["last_ms"] = e["time_ms"]
    closed = {r["verdict"]: r["n"] for r in app.db.all(
        "SELECT verdict, count(*) AS n FROM incidents WHERE status = 'closed' AND closed_ms >= ? GROUP BY verdict", since)}
    acks = app.db.all("SELECT min(e.time_ms) - i.opened_ms AS ms FROM incidents i JOIN events e ON e.incident_id = i.id "
                      "WHERE i.opened_ms >= ? AND e.stream = 'api' AND e.title = 'Acknowledged' GROUP BY i.id", since)
    runs = [detection(app, r) for r in app.db.all(
        "SELECT id, attack, mode, started_ms, stopped_ms FROM runs WHERE started_ms >= ? AND mode <> 'off' ORDER BY id", since)]
    return {"days": [{"day": d, **n} for d, n in per_day.items()], "rules": sorted(rules.values(), key=lambda r: -r["count"]),
            "techniques": list(techniques.values()), "closed": closed, "runs": runs,
            "incidents": app.db.value("SELECT count(*) FROM incidents WHERE opened_ms >= ?", since),
            "ack_ms": round(median(a["ms"] for a in acks)) if acks else None}


# ------------------------------------------------------------------ health

def health(app: Backend) -> dict[str, Any]:
    state, chains = app.live, app.db.all("SELECT stream, broken_at, problem FROM chains")
    return {"proxy": state is not None, "plc": bool(state and state["plc_answers"]),
            "learning": bool(state and state["learning"]),
            "evidence": all(c["broken_at"] is None for c in chains), "chains": chains}


@router.get("/health")
async def show_health(app: App) -> dict[str, Any]:
    """For monitoring, without a login. It tells no details."""
    parts = health(app)
    return {"ok": parts["proxy"] and parts["plc"] and parts["evidence"]}


@router.get("/status")
async def status(_: Me, app: App) -> dict[str, Any]:
    return {**health(app), "data_bytes": await asyncio.to_thread(folder_size, app.data), "open_tabs": len(app.hub.tabs)}


@router.get("/metrics")
async def metrics(app: App, me: Person = need("audit.read")) -> Response:
    """Prometheus text: ours, followed by the proxy's own numbers."""
    code, text = await app.proxy.call("GET", "/metrics")
    lines = [f"faultline_api_open_tabs {len(app.hub.tabs)}",
             f"faultline_incidents_open {app.db.value('SELECT count(*) FROM incidents WHERE status <> ?', 'closed')}"]
    return Response("\n".join(lines) + "\n" + (text if code == 200 else ""), media_type="text/plain; version=0.0.4")

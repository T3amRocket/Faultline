"""Incidents: the list, the timeline, and what people do about them."""

from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import Field

from api.access import App, Me, Strict
from api.backend import Backend
from api.db import Row
from api.inbox import INCIDENTS, fold, incident_row
from api.people import Person, now_ms
from common.events import TECHNIQUES

router = APIRouter()
VERDICTS = {"real": "a real incident", "false": "a false alarm", "test": "a test"}
HELP = "Use /ack, /assign name, /note text, /escalate reason, or /close real|false|test cause."


class Message(Strict):
    text: str = Field(min_length=1, max_length=1800)


def load(app: Backend, number: int, user_id: int = 0) -> Row:
    row: Row | None = incident_row(app.db, number, user_id)
    if row is None:
        raise HTTPException(404, "There is no such incident.")
    return row


def records(app: Backend, number: int, custody: bool = False) -> list[Row]:
    """The sealed records of one incident, oldest first."""
    rows = app.db.all("SELECT body FROM events WHERE incident_id = ? ORDER BY time_ms, stream, seq", number)
    found = [json.loads(r["body"]) for r in rows]
    return [e for e in found if (e.get("data", {}).get("kind") == "custody") == custody]


def like(search: str) -> str:
    """A LIKE pattern that finds exactly this text. Use it with ESCAPE '\\'."""
    return "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def captures_during(app: Backend, incident: Row) -> list[Row]:
    """The records of all captures that ran during this incident. One capture can cover several incidents."""
    rows = app.db.all("SELECT body FROM events WHERE stream = 'proxy' AND type = 'capture' AND time_ms >= ? AND "
                      "body ->> '$.data.from_ms' <= ? AND body ->> '$.data.to_ms' >= ? ORDER BY seq",
                      incident["opened_ms"], incident["active_ms"], incident["opened_ms"])
    return [json.loads(r["body"]) for r in rows]


@router.get("/incidents")
async def listing(me: Me, app: App, status: Literal["open", "closed", "all"] = "open",
                  severity: Literal["", "critical", "warning"] = "", mine: bool = False,
                  search: str = Query("", max_length=100), limit: int = Query(100, ge=1, le=300)) -> dict[str, Any]:
    where = ["1 = 1"]
    values: list[Any] = []
    if status != "all":
        where.append("i.status = 'closed'" if status == "closed" else "i.status <> 'closed'")
    if severity:
        where.append("i.severity = ?")
        values.append(severity)
    if mine:
        where.append("i.assignee = ?")
        values.append(me.id)
    if search:
        # Search what people can read, not the raw records: those are full of digits and field names.
        where.append("(CAST(i.id AS TEXT) = ? OR i.title || ' ' || i.asset || ' ' || i.root_cause LIKE ? ESCAPE '\\' "
                     "OR EXISTS (SELECT 1 FROM events e WHERE e.incident_id = i.id AND e.title || ' ' || e.user || ' ' || "
                     "coalesce(e.body ->> 'message', '') || ' ' || coalesce(e.body ->> 'source', '') LIKE ? ESCAPE '\\'))")
        values += [search.lstrip("#"), like(search), like(search)]
    rows = app.db.all(f"{INCIDENTS} WHERE {' AND '.join(where)} ORDER BY i.last_ms DESC LIMIT ?",  # nosec B608
                      me.id, *values, limit)
    found = app.db.value(f"SELECT count(*) FROM incidents i WHERE {' AND '.join(where)}", *values)  # nosec B608
    counts = app.db.one("SELECT count(*) FILTER (WHERE status <> 'closed') AS open, "
                        "count(*) FILTER (WHERE status = 'closed') AS closed FROM incidents")
    return {"incidents": rows, "found": found, "counts": counts}


@router.get("/incidents/{number}")
async def detail(number: int, me: Me, app: App) -> dict[str, Any]:
    incident, entries = load(app, number, me.id), records(app, number)
    used = sorted({e["technique"] for e in entries if e.get("technique")})
    return {
        "incident": incident, "timeline": fold(entries),
        "techniques": [{"id": t, "name": TECHNIQUES.get(t, "")} for t in used],
        "sources": sorted({(e["source"], e.get("device", "")) for e in entries if e.get("source")}),
        "captures": [e["data"] for e in captures_during(app, incident)],
        "overrides": overrides(app, "o.incident_id = ?", number),
    }


def overrides(app: Backend, where: str, *values: Any) -> list[Row]:
    rows = app.db.all("SELECT o.*, a.username AS requested_by_name, b.username AS decided_by_name FROM overrides o "
                      "JOIN users a ON a.id = o.requested_by LEFT JOIN users b ON b.id = o.decided_by "
                      f"WHERE {where} ORDER BY o.id DESC", *values)  # nosec B608: only fixed text gets here
    return [{**r, "writes": json.loads(r["writes"])} for r in rows]


@router.get("/incidents/{number}/samples")
async def chart(number: int, _: Me, app: App) -> dict[str, Any]:
    row = load(app, number)
    return app.samples(row["opened_ms"] - 60_000, min(row["active_ms"] + 180_000, now_ms()))


@router.post("/incidents/{number}/read")
async def mark_read(number: int, me: Me, app: App) -> dict[str, Any]:
    row = load(app, number)
    app.db.run("INSERT INTO reads (user_id, incident_id, seen) VALUES (?, ?, ?) "
               "ON CONFLICT DO UPDATE SET seen = excluded.seen", me.id, number, row["entries"])
    return {"ok": True}


def parse(text: str) -> tuple[str, str]:
    """"/close false The sensor was broken" becomes ("close", "false The sensor was broken")."""
    if not text.startswith("/"):
        return "note", text
    word, _, rest = text[1:].partition(" ")
    if word not in ("ack", "assign", "note", "escalate", "close"):
        raise HTTPException(422, f"I do not know /{word}. {HELP}")
    return word, rest.strip()


@router.post("/incidents/{number}/messages")
async def write(number: int, body: Message, me: Me, app: App) -> dict[str, Any]:
    """The composer under the timeline. The buttons on the page send the same commands."""
    row = load(app, number)
    word, rest = parse(body.text)
    right = "incident.ack" if word == "ack" else "incident.triage"
    if not me.may(right):
        raise HTTPException(403, "Only an analyst can do this." if right == "incident.triage" else
                            "Only an operator or an analyst can do this.")
    if row["status"] == "closed" and word != "note":
        raise HTTPException(409, "This incident is closed. You can still add notes.")
    {"ack": _ack, "assign": _assign, "note": _note, "escalate": _escalate, "close": _close}[word](app, me, row, rest)
    return {"ok": True}


def _ack(app: Backend, me: Person, row: Row, rest: str) -> None:
    if row["status"] != "open":
        raise HTTPException(409, "Someone has already acknowledged this.")
    app.db.run("UPDATE incidents SET status = 'acknowledged' WHERE id = ?", row["id"])
    app.record(me, "Acknowledged", rest or "I have seen this.", kind="ack", incident=row["id"])


def _assign(app: Backend, me: Person, row: Row, rest: str) -> None:
    name = me.username if rest in ("me", "") else rest.lstrip("@")
    user = app.db.one("SELECT id, username, name FROM users WHERE username = ? AND active = 1", name)
    if user is None:
        raise HTTPException(422, f"There is no active user called {name}.")
    app.db.run("UPDATE incidents SET assignee = ? WHERE id = ?", user["id"], row["id"])
    app.record(me, "Assigned", f"Assigned to {user['name']} ({user['username']}).", kind="assign", incident=row["id"])


def _note(app: Backend, me: Person, row: Row, rest: str) -> None:
    if not rest:
        raise HTTPException(422, "The note is empty.")
    app.record(me, "Note", rest, kind="note", incident=row["id"])


def _escalate(app: Backend, me: Person, row: Row, rest: str) -> None:
    if row["escalated"]:
        raise HTTPException(409, "This incident is already escalated.")
    app.db.run("UPDATE incidents SET escalated = 1 WHERE id = ?", row["id"])
    app.record(me, "Escalated", rest or "This needs more people.", kind="escalate", incident=row["id"])
    app.notifier.incident(load(app, row["id"]), f"escalated by {me.username}")


def _close(app: Backend, me: Person, row: Row, rest: str) -> None:
    verdict, _, cause = rest.partition(" ")
    if verdict not in VERDICTS or not cause.strip():
        raise HTTPException(422, "Say how it ended and why: /close real, /close false or /close test, then the cause.")
    app.db.run("UPDATE incidents SET status = 'closed', verdict = ?, root_cause = ?, closed_ms = ? WHERE id = ?",
               verdict, cause.strip(), now_ms(), row["id"])
    app.record(me, "Closed", f"Closed as {VERDICTS[verdict]}. Cause: {cause.strip()}", kind="close", incident=row["id"],
               verdict=verdict)

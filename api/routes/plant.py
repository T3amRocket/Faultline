"""The plant: charts, protection mode, confirming readings, overrides, devices and the attack range."""

from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from pydantic import Field

from api.access import App, Me, Strict, need
from api.backend import Backend
from api.people import Person, now_ms
from api.routes.incidents import overrides
from common.registers import plc_registers
from faultline.proxy.policy import parse_policy

router = APIRouter()
OVERRIDE_S = 60           # how long an approved override can be used
ASK_WITHIN_MS = 600_000   # only a recent refusal can be overridden


class ModeChange(Strict):
    mode: Literal["off", "monitor", "protect"]
    reason: str = Field(min_length=3, max_length=300)


class Ask(Strict):
    seq: int = Field(ge=1)
    reason: str = Field(min_length=5, max_length=500)


class AssetNote(Strict):
    label: str = Field("", max_length=60)
    note: str = Field("", max_length=300)


def passed_on(answer: tuple[int, Any]) -> Any:
    """Turn a refusal from an internal service into the same refusal for the browser."""
    status, body = answer
    if status != 200:
        raise HTTPException(status, body.get("message", "The request was refused.") if isinstance(body, dict) else body)
    return body


@router.get("/names")
async def names(_: Me, app: App) -> dict[str, Any]:
    """What registers and devices are called, so that the web app needs no copy of the config files."""
    return {"registers": [{"address": r.address, "name": r.name, "label": r.label, "scale": r.scale, "unit": r.unit,
                           "words": r.words} for r in plc_registers().by_name.values()],
            "devices": app.site.raw["labels"]}


@router.get("/traffic")
async def traffic(_: Me, app: App) -> dict[str, Any]:
    """The newest messages. After that, the live connection brings more."""
    return {"items": list(app.traffic)}


@router.post("/mode")
async def change_mode(body: ModeChange, app: App, me: Person = need("mode.change")) -> dict[str, Any]:
    """An engineer may switch protection on, but only an admin may lower it. The proxy knows which of the two this is."""
    answer = passed_on(await app.proxy.call("POST", "/mode", {"mode": body.mode, "user": me.username,
                                                              "may_lower": me.may("mode.lower")}))
    app.record(me, "Protection mode changed", f"{me.username} set the mode to {body.mode}. Reason: {body.reason}",
               kind="mode", mode=body.mode)
    return dict(answer)


@router.post("/confirm")
async def confirm(app: App, me: Person = need("plant.confirm")) -> dict[str, Any]:
    """An operator checked the gauge on the boiler. Faultline still checks that the readings agree."""
    answer = passed_on(await app.proxy.call("POST", "/confirm", {"user": me.username}))
    app.record(me, "Readings confirmed", f"{me.username} checked the boiler and confirmed the readings.", kind="confirm")
    return dict(answer)


# ------------------------------------------------------------------ overrides

@router.get("/overrides")
async def list_overrides(_: Me, app: App) -> list[dict[str, Any]]:
    return overrides(app, "o.status = 'asked' AND o.requested_ms > ?", now_ms() - ASK_WITHIN_MS)


@router.post("/overrides")
async def ask_override(body: Ask, app: App, me: Person = need("override.ask")) -> dict[str, Any]:
    """Ask to send a command anyway that the consequence engine blocked."""
    row = app.db.one("SELECT body, incident_id, time_ms FROM events WHERE stream = 'proxy' AND seq = ? "
                     "AND rule = 'C-01' AND action = 'blocked'", body.seq)
    if row is None or row["incident_id"] is None:
        raise HTTPException(404, "Only a command that the consequence check blocked can be overridden.")
    if now_ms() - row["time_ms"] > ASK_WITHIN_MS:
        raise HTTPException(409, "This was too long ago. Send the command again first.")
    request = json.loads(row["body"])["request"]
    writes = {request["address"] + i: v for i, v in enumerate(request["values"])}
    if app.db.one("SELECT id FROM overrides WHERE status = 'asked' AND writes = ? AND requested_ms > ?",
                  json.dumps(writes), now_ms() - ASK_WITHIN_MS):
        raise HTTPException(409, "Someone has already asked for this. An engineer has to decide.")
    m = plc_registers().by_address
    what = ", ".join(f"{m[a].label} = {m[a].say(m[a].decode(v))}" for a, v in writes.items())
    device = json.loads(row["body"])["device"]
    number = app.db.run(
        "INSERT INTO overrides (incident_id, device, writes, what, reason, status, requested_by, requested_ms) "
        "VALUES (?, ?, ?, ?, ?, 'asked', ?, ?)", row["incident_id"], device, json.dumps(writes), what, body.reason, me.id,
        now_ms())
    app.record(me, "Override requested", f"{me.username} asks to send {what} anyway. Reason: {body.reason}",
               kind="override", incident=row["incident_id"], override=number)
    return {"ok": True, "message": "An engineer has to approve this."}


@router.post("/overrides/{number}/{decision}")
async def decide_override(number: int, decision: Literal["approve", "reject"], app: App,
                          me: Person = need("override.approve")) -> dict[str, Any]:
    async with app.deciding:  # one after the other, or two people could approve and reject at the same moment
        found = overrides(app, "o.id = ?", number)
        if not found or found[0]["status"] != "asked" or now_ms() - found[0]["requested_ms"] > ASK_WITHIN_MS:
            raise HTTPException(409, "This request is no longer open.")
        o = found[0]
        if o["requested_by"] == me.id:
            raise HTTPException(403, "A second person must decide this.")
        if decision == "approve":
            passed_on(await app.proxy.call("POST", "/override", {
                "id": str(number), "device": o["device"], "writes": o["writes"], "seconds": OVERRIDE_S,
                "user": o["requested_by_name"], "approved_by": me.username}))
        app.db.run("UPDATE overrides SET status = ?, decided_by = ?, decided_ms = ?, expires_ms = ? WHERE id = ?",
                   "approved" if decision == "approve" else "rejected", me.id, now_ms(),
                   now_ms() + OVERRIDE_S * 1000 if decision == "approve" else None, number)
    app.record(me, "Override approved" if decision == "approve" else "Override rejected",
               f"{me.username} approved {o['what']}. It can be sent once within {OVERRIDE_S} seconds."
               if decision == "approve" else f"{me.username} rejected {o['what']}.", kind="override",
               incident=o["incident_id"], override=number)
    return {"ok": True}


# ------------------------------------------------------------------ devices

@router.get("/assets")
async def assets(_: Me, app: App) -> dict[str, Any]:
    """The site map, together with what Faultline has really seen."""
    seen, online = passed_on(await app.proxy.call("GET", "/devices")), app.live is not None
    text = app.db.value("SELECT text FROM policies WHERE status = 'active'")
    rights = {d.name: d.rights for d in parse_policy(text).devices} if text else {}
    notes = {r["address"]: r for r in app.db.all("SELECT * FROM assets")}
    rows = []
    for host, zones in app.site.hosts.items():
        for zone in zones:
            address = app.site.address(host, zone)
            rows.append({"address": address, "name": host, "label": app.site.label(host), "zone": zone,
                         "seen": seen["devices"].get(address), "rights": rights.get(host, []),
                         "connected": seen["connected"].get(address, 0)})
    known = {r["address"] for r in rows}
    for address, activity in seen["devices"].items():
        if address not in known:
            rows.append({"address": address, "name": "unknown", "label": "Unknown device", "zone": "ops", "seen": activity,
                         "rights": [], "connected": seen["connected"].get(address, 0)})
    for r in rows:
        note = notes.get(r["address"], {})
        r["note"], r["label"] = note.get("note", ""), note.get("label") or r["label"]
    return {"assets": rows, "zones": app.site.zones, "conduits": app.site.raw["conduits"],
            "plc_answers": online and seen["plc_answers"]}


@router.put("/assets/{address}")
async def note_asset(address: str, body: AssetNote, app: App, me: Person = need("assets.edit")) -> dict[str, Any]:
    seen = passed_on(await app.proxy.call("GET", "/devices"))["devices"]
    if address not in app.site.names and address not in seen:
        raise HTTPException(404, "There is no such device.")
    # One device can have an address in several zones. Then the name is for all of them.
    host = app.site.names.get(address)
    for same in [a for a, name in app.site.names.items() if name == host] or [address]:
        app.db.run("INSERT INTO assets (address, label, note) VALUES (?, ?, ?) ON CONFLICT (address) DO UPDATE SET "
                   "label = excluded.label, note = excluded.note", same, body.label, body.note)
    app.record(me, "Device described", f"{me.username} described {address}: {body.label or 'no name'}.", kind="asset")
    return {"ok": True}


# ------------------------------------------------------------------ attack range

def detection(app: Backend, run: dict[str, Any]) -> dict[str, Any]:
    """The first real alert after an attack started. Seeing a new device is not a detection."""
    until = (run["stopped_ms"] or now_ms()) + 1000
    first = app.db.one("SELECT time_ms, rule, title, action FROM events WHERE stream = 'proxy' AND type = 'alert' AND "
                       "severity <> 'info' AND rule NOT IN ('R-07', 'R-10') AND time_ms BETWEEN ? AND ? "
                       "ORDER BY time_ms LIMIT 1", run["started_ms"], until)
    return {**run, "detected_ms": first and first["time_ms"] - run["started_ms"], "rule": first and first["rule"],
            "alert": first and first["title"], "action": first and first["action"]}


@router.get("/range")
async def show_range(app: App, me: Person = need("range.use")) -> dict[str, Any]:
    status = passed_on(await app.lab.call("GET", "/range"))
    runs = app.db.all("SELECT id, attack, mode, started_ms, stopped_ms FROM runs ORDER BY id DESC LIMIT 12")
    return {**status, "runs": [detection(app, r) for r in runs]}


@router.post("/range/start/{attack}")
async def start_attack(attack: Literal["A1", "A2", "A3", "A4", "A5", "A6"], app: App,
                       me: Person = need("range.use")) -> dict[str, Any]:
    mode = app.live["mode"] if app.live else "unknown"
    started = now_ms()
    answer = passed_on(await app.lab.call("POST", f"/range/start/{attack}"))
    app.db.run("INSERT INTO runs (attack, mode, user_id, started_ms) VALUES (?, ?, ?, ?)", attack, mode, me.id, started)
    app.record(me, "Attack started", f"{me.username} started {attack} in the simulation. Protection mode: {mode}.",
               kind="range", attack=attack)
    return dict(answer)


@router.post("/range/stop")
async def stop_attack(app: App, me: Person = need("range.use")) -> dict[str, Any]:
    answer = passed_on(await app.lab.call("POST", "/range/stop"))
    app.db.run("UPDATE runs SET stopped_ms = ? WHERE stopped_ms IS NULL", now_ms())
    app.record(me, "Attack stopped", f"{me.username} stopped the attack.", kind="range")
    return dict(answer)


@router.post("/range/reset")
async def reset(app: App, me: Person = need("range.use")) -> dict[str, Any]:
    """Stop the attack, refill the boiler, and put the controller back to normal."""
    answer = passed_on(await app.lab.call("POST", "/range/reset"))
    app.db.run("UPDATE runs SET stopped_ms = ? WHERE stopped_ms IS NULL", now_ms())
    passed_on(await app.proxy.call("POST", "/reset", {"user": me.username}))
    app.record(me, "Simulation reset", f"{me.username} reset the simulated plant.", kind="range")
    return dict(answer)

"""Evidence: check it, replay it, export it. Every look and every export is recorded."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Response

from api.access import App, Me, need
from api.backend import Backend
from api.db import Row
from api.inbox import fold
from api.people import Person, now_ms
from api.routes.incidents import captures_during, load, records
from common.events import TECHNIQUES
from common.keys import STREAMS
from faultline.proxy.policy import PolicyError
from forensics.check import capture_state, check_all
from forensics.package import build_package
from forensics.pcap import read_pcap
from forensics.replay import NOT_IN_A_REPLAY, from_records, rebuild
from forensics.report import build_report

router = APIRouter()


def custody(app: Backend, me: Person, number: int, item: str, how: str, sha256: str = "") -> None:
    """The chain of custody: who saw or took which item, and when."""
    app.record(me, f"Evidence {how}", f"{me.username} {how} {item}.", kind="custody", incident=number, item=item, how=how,
               **({"sha256": sha256} if sha256 else {}))


async def full_check(app: Backend) -> dict[str, Any]:
    async with app.heavy:
        return await asyncio.to_thread(check_all, app.data)


def captures_of(app: Backend, incident: Row) -> list[Row]:
    return [{**e["data"], "record": e["seq"], "state": capture_state(app.evidence, e["data"]["file"], e["data"]["sha256"])}
            for e in captures_during(app, incident)]


@router.get("/forensics/check")
async def check(me: Me, app: App) -> dict[str, Any]:
    result = await full_check(app)
    app.record(me, "Evidence checked", f"{me.username} checked all evidence. Result: "
               f"{'everything adds up' if result['ok'] else 'something was changed'}.", kind="check", ok=result["ok"])
    return result


@router.get("/incidents/{number}/evidence")
async def evidence(number: int, _: Me, app: App) -> dict[str, Any]:
    incident, entries = load(app, number), records(app, number)
    keep = ("stream", "seq", "time_ms", "title", "type", "hash")
    return {"records": [{k: e[k] for k in keep} for e in entries], "captures": captures_of(app, incident),
            "custody": [{"time_ms": e["time_ms"], "user": e.get("user", ""), "text": e["message"]}
                        for e in records(app, number, custody=True)]}


def find_capture(app: Backend, number: int, file: str) -> Row:
    """Only files that a sealed record names. So no request can reach any other file."""
    for c in captures_of(app, load(app, number)):
        if c["file"] == file:
            return c
    raise HTTPException(404, "This incident has no such capture.")


@router.get("/incidents/{number}/replay")
async def replay(number: int, file: str, me: Me, app: App) -> dict[str, Any]:
    """Rebuild the incident from the captured packets, and compare with the recorded alerts."""
    capture = find_capture(app, number, file)
    if capture["state"] == "missing":
        raise HTTPException(410, "The capture file is missing.")
    path, begin = app.evidence / "captures" / file, capture["from_ms"]
    # Every alert that was sealed while this capture ran, also from other incidents: the packets are of all of them.
    alerts = [json.loads(r["body"]) for r in app.db.all(
        "SELECT body FROM events WHERE stream = 'proxy' AND type IN ('alert', 'response') AND time_ms >= ? AND seq < ? "
        "ORDER BY seq", begin, capture["record"])]
    policy = next((e["policy"] for e in alerts if e.get("policy")), "")
    text = app.db.value("SELECT text FROM policies WHERE sha256 LIKE ? || '%'", policy) or ""
    until_then = [json.loads(r["body"]) for r in app.db.all(
        "SELECT body FROM events WHERE stream = 'proxy' AND seq < ? AND (type <> 'alert' OR time_ms <= ?) "
        "ORDER BY seq DESC LIMIT 5000", capture["record"], begin)]
    start, decisions = from_records(until_then[::-1], begin)
    try:
        async with app.heavy:
            result = await asyncio.to_thread(lambda: rebuild(read_pcap(path), text, start, app.site, decisions))
    except (ValueError, PolicyError) as e:
        changed = " was changed after it was saved, and" if capture["state"] == "changed" else ""
        raise HTTPException(422, f"The capture{changed} cannot be replayed: {e}") from None
    custody(app, me, number, file, "viewed", capture["sha256"])
    recorded = [{"ms": e["time_ms"], "rule": e.get("rule", ""), "title": e["title"], "action": e["action"]} for e in alerts]
    return {**result, "recorded": recorded, "state": capture["state"],
            "from_ms": begin, "to_ms": capture["to_ms"],
            "again": [a["rule"] for a in result["alarms"] if a["rule"]],
            "expected": [a["rule"] for a in recorded if a["rule"] and a["rule"] not in NOT_IN_A_REPLAY]}


def download(content: bytes, name: str, kind: str) -> Response:
    return Response(content, media_type=kind, headers={"content-disposition": f'attachment; filename="{name}"'})


@router.get("/incidents/{number}/captures/{file}")
async def get_capture(number: int, file: str, app: App, me: Person = need("evidence.export")) -> Response:
    capture = find_capture(app, number, file)
    try:
        content = await asyncio.to_thread((app.evidence / "captures" / capture["file"]).read_bytes)
    except FileNotFoundError:
        raise HTTPException(410, "The capture file is missing.") from None
    custody(app, me, number, file, "exported", hashlib.sha256(content).hexdigest())
    return download(content, file, "application/vnd.tcpdump.pcap")


async def facts_about(app: Backend, me: Person, number: int) -> dict[str, Any]:
    incident, entries = load(app, number), records(app, number)
    used = sorted({e["technique"] for e in entries if e.get("technique")})
    return {"incident": incident, "timeline": fold(entries), "custody": records(app, number, custody=True),
            "samples": app.samples(incident["opened_ms"] - 60_000, incident["active_ms"] + 180_000),
            "captures": captures_of(app, incident), "check": await full_check(app),
            "techniques": [{"id": t, "name": TECHNIQUES.get(t, "")} for t in used],
            "author": f"{me.name} ({me.username})", "created_ms": now_ms(), "labels": app.site.raw["labels"]}


@router.get("/incidents/{number}/report.pdf")
async def report(number: int, app: App, me: Person = need("evidence.export")) -> Response:
    facts = await facts_about(app, me, number)
    async with app.heavy:
        content = await asyncio.to_thread(build_report, facts)
    custody(app, me, number, "the report", "exported", hashlib.sha256(content).hexdigest())
    return download(content, f"faultline-incident-{number}.pdf", "application/pdf")


@router.get("/incidents/{number}/package.zip")
async def package(number: int, app: App, me: Person = need("evidence.export")) -> Response:
    facts = await facts_about(app, me, number)
    files = [c["file"] for c in facts["captures"]]
    async with app.heavy:
        try:
            pdf = await asyncio.to_thread(build_report, facts)
        except Exception as e:  # the evidence matters more than its nice version
            app.log.error("the report for incident %d failed, so the package has none", number, exc_info=e)
            pdf = None
        content = await asyncio.to_thread(build_package, app.data, facts, files, pdf)
    custody(app, me, number, "the evidence package", "exported", hashlib.sha256(content).hexdigest())
    return download(content, f"faultline-incident-{number}.zip", "application/zip")


@router.get("/events.jsonl")
async def export(app: App, days: int = Query(1, ge=1, le=90), me: Person = need("evidence.export")) -> Response:
    """All records of the last days, one JSON object per line, for a SIEM."""
    rows = app.db.all("SELECT body FROM events WHERE time_ms >= ? ORDER BY time_ms, stream, seq",
                      now_ms() - days * 86_400_000)
    app.record(me, "Events exported", f"{me.username} exported {len(rows)} records of the last {days} day(s) from "
               f"{len(STREAMS)} chains.", kind="export")
    return download("".join(r["body"] + "\n" for r in rows).encode(), "faultline-events.jsonl", "application/x-ndjson")

"""Policy changes: one engineer proposes, one admin approves. Never the same person."""

from __future__ import annotations

from difflib import SequenceMatcher
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from api.access import App, Me, Strict, need
from api.backend import Backend
from api.people import Person, now_ms
from api.routes.plant import passed_on
from faultline.proxy.policy import MAX_TEXT, PolicyError, parse_policy, policy_hash

router = APIRouter()
LIST = ("SELECT p.number, p.sha256, p.status, p.comment, p.proposed_ms, p.decided_ms, a.username AS proposed_by, "
        "b.username AS decided_by, p.text FROM policies p LEFT JOIN users a ON a.id = p.proposed_by "
        "LEFT JOIN users b ON b.id = p.decided_by")


class Draft(BaseModel):  # keeps spaces, because they matter in YAML
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=MAX_TEXT)


class Proposal(Draft):
    comment: str = Field(min_length=5, max_length=500)


class Decision(Strict):
    compared_with: int | None = None  # the active version that the person saw next to this one


def diff(old: str, new: str) -> list[dict[str, Any]]:
    """Line by line: what stays, what goes, what is new."""
    a, b, lines = old.splitlines(), new.splitlines(), []
    for tag, a1, a2, b1, b2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            lines += [{"kind": "same", "old": a1 + i + 1, "new": b1 + i + 1, "text": t} for i, t in enumerate(a[a1:a2])]
        else:
            lines += [{"kind": "removed", "old": a1 + i + 1, "new": None, "text": t} for i, t in enumerate(a[a1:a2])]
            lines += [{"kind": "added", "old": None, "new": b1 + i + 1, "text": t} for i, t in enumerate(b[b1:b2])]
    return lines


def active(app: Backend) -> dict[str, Any]:
    row = app.db.one(LIST + " WHERE p.status = 'active'")
    if row is None:
        raise HTTPException(503, "The policy is not loaded yet. Try again in a moment.")
    return row


def usable(app: Backend, text: str) -> str:
    """The clean text, or a clear refusal. Uses the same checks as the proxy."""
    clean = text.replace("\r\n", "\n")
    try:
        parse_policy(clean, frozenset(app.site.hosts))
    except PolicyError as e:
        raise HTTPException(422, str(e)) from None
    return clean


@router.get("/policy")
async def show(_: Me, app: App) -> dict[str, Any]:
    rows = app.db.all(LIST + " ORDER BY p.number DESC")
    return {"active": active(app), "versions": [{k: v for k, v in r.items() if k != "text"} for r in rows]}


@router.get("/policy/{number}")
async def version(number: int, _: Me, app: App) -> dict[str, Any]:
    row = app.db.one(LIST + " WHERE p.number = ?", number)
    if row is None:
        raise HTTPException(404, "There is no such version.")
    current = active(app)
    return {**row, "compared_with": current["number"], "diff": diff(current["text"], row["text"])}


@router.post("/policy/check")
async def check(body: Draft, app: App, me: Person = need("policy.propose")) -> dict[str, Any]:
    text = usable(app, body.text)
    lines = diff(active(app)["text"], text)
    return {"ok": True, "diff": lines, "changed": any(line["kind"] != "same" for line in lines)}


@router.post("/policy")
async def propose(body: Proposal, app: App, me: Person = need("policy.propose")) -> dict[str, Any]:
    text = usable(app, body.text)
    if policy_hash(text) == active(app)["sha256"]:
        raise HTTPException(409, "This is the same as the active policy.")
    number = app.db.value("SELECT coalesce(max(number), 0) + 1 FROM policies")
    app.db.run("INSERT INTO policies (number, text, sha256, status, comment, proposed_by, proposed_ms) "
               "VALUES (?, ?, ?, 'proposed', ?, ?, ?)", number, text, policy_hash(text), body.comment, me.id, now_ms())
    app.record(me, "Policy change proposed", f"{me.username} proposed version {number}: {body.comment}", kind="policy",
               number=number, sha256=policy_hash(text))
    return {"ok": True, "number": number, "message": "An admin has to approve this."}


@router.post("/policy/{number}/{decision}")
async def decide(number: int, decision: Literal["approve", "reject"], body: Decision, app: App,
                 me: Person = need("policy.approve")) -> dict[str, Any]:
    async with app.deciding:  # one after the other, or two people could approve and reject at the same moment
        row = app.db.one("SELECT p.*, u.username FROM policies p LEFT JOIN users u ON u.id = p.proposed_by "
                         "WHERE p.number = ?", number)
        if row is None or row["status"] != "proposed":
            raise HTTPException(409, "This version is not waiting for a decision.")
        if row["proposed_by"] == me.id:
            raise HTTPException(403, "A second person must decide this.")
        if decision == "approve":
            if body.compared_with != active(app)["number"]:
                raise HTTPException(409, "Another version became active in the meantime. Look at the changes again.")
            # The proxy goes first. If it refuses, nothing changes here either.
            passed_on(await app.proxy.call("PUT", "/policy", {"text": row["text"], "number": number,
                                                              "user": row["username"], "approved_by": me.username}))
        with app.db.transaction():
            if decision == "approve":
                app.db.run("UPDATE policies SET status = 'replaced' WHERE status = 'active'")
            app.db.run("UPDATE policies SET status = ?, decided_by = ?, decided_ms = ? WHERE number = ?",
                       "active" if decision == "approve" else "rejected", me.id, now_ms(), number)
    done = "approved" if decision == "approve" else "rejected"
    app.record(me, f"Policy change {done}", f"{me.username} {done} version {number} by {row['username']}.", kind="policy",
               number=number, sha256=row["sha256"])
    return {"ok": True}

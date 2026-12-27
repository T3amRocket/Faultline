"""Ties the database, the evidence files and the live data together."""

from __future__ import annotations

import asyncio
import json
from collections import deque
from typing import Any

from api.db import Database, Row
from api.inbox import Filed, Inbox, incident_row
from api.links import Hub, Link, Unreachable
from api.notify import Notifier, Settings
from api.people import Person, create_demo_accounts, end_sessions, now_ms
from api.security import Vault, hash_password, new_password
from common import passes
from common.chain import ChainWriter, Journal
from common.events import make_event
from common.keys import private_key, secret
from common.service import Service

LIVE_S, SAMPLE_MS = 0.2, 500
DAY_MS = 86_400_000
KEEP_SAMPLES_MS = 3 * DAY_MS
SAMPLE_FIELDS = ("level", "pressure", "steam_flow", "feed_flow")


class Backend:
    def __init__(self, service: Service):
        self.service, self.site, self.data, self.log = service, service.site, service.data, service.log
        self.db = Database(self.data / "faultline.db")
        self.evidence = self.data / "evidence"
        self.journal = Journal(ChainWriter(self.evidence / "api", "api", private_key(self.data, "api")), self.log)
        self.inbox, self.hub = Inbox(self.db, self.evidence), Hub()
        self.proxy = Link(self.site, service.token, "faultline", "mgmt")
        self.lab = Link(self.site, service.token, "attack_lab", "attack")
        self.vault = Vault(secret(self.data, "totp.key"))
        self.pass_key, self.ended = private_key(self.data, "pass"), passes.Ended(self.data)
        self.notifier = Notifier(Settings(self.db, self.vault), self.log)
        self.live: Row | None = None               # the newest state, or None if Faultline does not answer
        self.traffic: deque[Row] = deque(maxlen=1000)
        self.traffic_number = 0
        self.sampled_ms = 0
        self.other_policy = 0                      # how many times in a row Faultline named another policy
        self.hashing = asyncio.Lock()              # each password check needs 64 MB, and see checked() in session.py
        self.deciding = asyncio.Lock()             # approvals: two at once could both count
        self.heavy = asyncio.Lock()                # reports and full checks, one at a time
        self.nobody = hash_password(new_password())  # compared when the username does not exist

    async def start(self) -> None:
        create_demo_accounts(self.db, self.data)
        service = self.service
        service.on_stop(self.close)
        service.spawn(service.every(0.3, self.read_evidence))
        service.spawn(service.every(LIVE_S, self.poll_live))
        service.spawn(service.every(60, self.housekeeping))
        service.spawn(self.notifier.run())
        service.spawn(self.adopt_policy())

    def close(self) -> None:
        self.journal.close()
        self.db.close()

    async def hash(self, password: str) -> str:
        async with self.hashing:
            return await asyncio.to_thread(hash_password, password)

    def end_sessions(self, where: str, *values: Any) -> None:
        try:
            end_sessions(self.db, self.ended, where, *values)
        except OSError as e:
            self.log.critical("the list of ended sessions cannot be written, so their passes run on for a while: %s", e)

    # ------------------------------------------------------------ records

    def record(self, who: Person | None, title: str, message: str, *, kind: str, incident: int | None = None,
               severity: str = "info", type: str = "action", layer: str = "person", once: str = "", **data: Any) -> None:
        """Write what a person (or the system) did into the evidence chain. This is also the audit log.

        With `once`, repeats of the same thing within a minute are only counted.
        """
        extra = {"kind": kind, **({"incident": incident} if incident else {}), **data}
        event = make_event(type=type, layer=layer, severity=severity, action="logged", user=who.username if who else "",
                           title=title, message=message[:1900], data=extra)
        if once:
            self.journal.add_once(once, event)
        else:
            self.journal.add(event)
        self._take("api")

    async def read_evidence(self) -> None:
        self.journal.tick()
        for stream in self.inbox.tails:
            self._take(stream)

    def _take(self, stream: str) -> None:
        filed, problem = self.inbox.read(stream)
        for item in filed:
            self._tell(item)
        if problem:
            self.log.critical("the %s evidence is broken: %s", stream, problem)
            self.record(None, "Evidence was changed", f"The {stream} evidence chain does not add up: {problem}. "
                        "Open Forensics for a full check.", kind="chain", severity="critical", type="system",
                        layer="system", chain=stream)

    def _tell(self, item: Filed) -> None:
        """Pass news on to open tabs and to the notification channels."""
        e = item.record
        if e.get("rule") == "C-03" and (used := e.get("data", {}).get("override")):
            self.db.run("UPDATE overrides SET status = 'used' WHERE id = ?", int(used))
        self.notifier.event(e)
        # Only that something happened, not what: not everyone may read the audit log.
        self.hub.send("event", stream=e["stream"], seq=e["seq"], what=e.get("data", {}).get("kind", e["type"]))
        if item.incident_id is None:
            return
        row = incident_row(self.db, item.incident_id)
        self.hub.send("incident", incident=row, opened=item.opened)
        if item.opened or item.worse:
            self.notifier.incident(row, "new" if item.opened else "now more serious")

    # ---------------------------------------------------------- live data

    async def poll_live(self) -> None:
        """Ask Faultline for its state, five times a second, and pass it on."""
        try:
            # A short limit, so that the open pages hear quickly, and steadily, that Faultline hangs.
            status, answer = await self.proxy.call("GET", f"/live?after={self.traffic_number}", limit_s=1)
            if status != 200:
                raise Unreachable("Faultline refused the request.")
        except Unreachable:
            self.live = None
            self.hub.send("state", state=None, ms=now_ms())
            return
        self.live, self.traffic_number = answer["state"], answer["traffic_number"]
        self.hub.send("state", state=self.live, ms=now_ms())
        if answer["traffic"]:
            self.traffic.extend(answer["traffic"])
            self.hub.send("traffic", items=answer["traffic"])
        self._sample()
        self._compare_policy(self.live["policy"])

    def _sample(self) -> None:
        state, now = self.live, now_ms()
        if state and state["fresh"] and state["reported"] and now - self.sampled_ms >= SAMPLE_MS:
            self.sampled_ms = now
            self.db.run("INSERT OR REPLACE INTO samples (time_ms, level, pressure, steam_flow, feed_flow, estimate, state) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)", now, *(state["reported"][f] for f in SAMPLE_FIELDS),
                        state["estimate"], state["state"])

    def samples(self, start: int, end: int, points: int = 600) -> dict[str, list[Any]]:
        """Chart data as columns. Long ranges are averaged, so a chart never gets too many points."""
        step = max(SAMPLE_MS, (end - start) // points)
        rows = self.db.all(
            "SELECT min(time_ms) AS ms, avg(level) AS level, avg(pressure) AS pressure, avg(steam_flow) AS steam_flow, "
            "avg(feed_flow) AS feed_flow, avg(estimate) AS estimate, max(state <> 'normal') AS untrusted FROM samples "
            "WHERE time_ms BETWEEN ? AND ? GROUP BY time_ms / ? ORDER BY ms", start, end, step)
        names = ("ms", *SAMPLE_FIELDS, "estimate", "untrusted")
        return {n: [r[n] if n in ("ms", "untrusted") or r[n] is None else round(r[n], 2) for r in rows] for n in names}

    async def housekeeping(self) -> None:
        self.db.run("DELETE FROM samples WHERE time_ms < ?", now_ms() - KEEP_SAMPLES_MS)
        self.db.run("DELETE FROM login_failures WHERE last_ms < ?", now_ms() - DAY_MS)

    # ------------------------------------------------------------- policy

    def _active_policy(self) -> Row | None:
        return self.db.one("SELECT number, sha256 FROM policies WHERE status = 'active'")

    async def adopt_policy(self) -> None:
        """At the very first start: take over the policy that Faultline comes with."""
        while self._active_policy() is None:
            try:
                _, used = await self.proxy.call("GET", "/policy")
            except Unreachable:
                await asyncio.sleep(1)
                continue
            self.db.run("INSERT INTO policies (number, text, sha256, status, comment, proposed_ms) "
                        "VALUES (?, ?, ?, 'active', 'The policy Faultline comes with', ?)",
                        used["number"], used["text"], used["hash"], now_ms())

    def _compare_policy(self, used: str) -> None:
        """Is Faultline really using the policy that two people approved? The file could be changed on the disk."""
        active = self._active_policy()
        if active is None or self.deciding.locked():  # a new one may be taking effect right now
            return
        self.other_policy = 0 if active["sha256"].startswith(used) else self.other_policy + 1
        if self.other_policy == 3:  # once may be an old answer that crossed with an approval
            self.record(None, "Faultline uses another policy", f"The last approved policy is version {active['number']}, "
                        "but Faultline is using a different one. Propose the right one again.", kind="policy",
                        severity="critical", type="system", layer="system")

    def people(self) -> list[Row]:
        return [{"id": r["id"], "username": r["username"], "name": r["name"], "roles": json.loads(r["roles"])}
                for r in self.db.all("SELECT * FROM users WHERE active = 1 ORDER BY name")]

"""Notifications: Telegram, a webhook, and syslog for a SIEM.

All of them are off until an admin fills them in, and all go one way: out. There
is no code here that receives anything, so nobody can control the plant from a
chat, not even with a stolen Telegram account.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import socket
from typing import Any

import httpx

from api.db import Database, Row
from api.inbox import SEVERITY
from api.people import now_ms
from api.security import Vault

DEFAULTS = {"telegram_token": "", "telegram_chat": "", "webhook_url": "", "webhook_secret": "", "syslog_host": "",
            "syslog_port": "514", "min_severity": "critical"}
SECRETS = ("telegram_token", "webhook_url", "webhook_secret")  # whoever knows a Slack address can post there
CHANNELS = ("telegram", "webhook", "syslog")
TRIES = (0, 2, 10)  # seconds to wait before each try

logging.getLogger("httpx").setLevel(logging.WARNING)  # its info lines would print the Telegram token


class Settings:
    def __init__(self, db: Database, vault: Vault):
        self.db, self.vault = db, vault

    def all(self) -> dict[str, str]:
        found = {r["name"]: r["value"] for r in self.db.all("SELECT name, value FROM settings")}
        for name in SECRETS:
            if name in found:
                found[name] = (self.vault.open(found[name], f"setting:{name}") or b"").decode()
        return DEFAULTS | found

    def save(self, changes: dict[str, str]) -> None:
        with self.db.transaction():
            for name, value in changes.items():
                if name in SECRETS and value:
                    value = self.vault.seal(value.encode(), f"setting:{name}")
                self.db.run("INSERT INTO settings (name, value) VALUES (?, ?) "
                            "ON CONFLICT (name) DO UPDATE SET value = excluded.value", name, value)


class Notifier:
    def __init__(self, settings: Settings, log: logging.Logger):
        self.settings, self.log = settings, log
        # One queue each, so that a webhook that hangs does not hold back the SIEM.
        self.queues: dict[str, asyncio.Queue[Row]] = {channel: asyncio.Queue(500) for channel in CHANNELS}
        self.http = httpx.AsyncClient(timeout=10, follow_redirects=False)
        self.last: dict[str, Row] = {}  # the latest result per channel, for the settings page

    def incident(self, row: Row, reason: str) -> None:
        """Tell people about a new or a worse incident."""
        s = self.settings.all()
        if SEVERITY[row["severity"]] >= SEVERITY[s["min_severity"]]:
            message = {"kind": "incident", "reason": reason, "incident": row["id"], "title": row["title"],
                       "severity": row["severity"], "asset": row["asset"], "time_ms": row["last_ms"]}
            for channel in ("telegram", "webhook"):
                self._put(channel, message, s)

    def event(self, record: Row) -> None:
        """Syslog gets every record. The SIEM decides what matters."""
        self._put("syslog", {"kind": "event", "record": record}, self.settings.all())

    def _put(self, channel: str, message: Row, s: dict[str, str]) -> None:
        if configured(s, channel):
            try:
                self.queues[channel].put_nowait(message)
            except asyncio.QueueFull:
                self.log.error("too many %s notifications are waiting, dropped one", channel)

    async def run(self) -> None:
        await asyncio.gather(*(self._deliver(channel) for channel in CHANNELS))

    async def _deliver(self, channel: str) -> None:
        while True:
            message = await self.queues[channel].get()
            await self.send(channel, message, self.settings.all())

    async def send(self, channel: str, message: Row, s: dict[str, str]) -> Row:
        """Try a few times. A failure is noted and never stops anything else."""
        problem = ""
        for wait in TRIES if message["kind"] != "test" else (0,):
            await asyncio.sleep(wait)
            try:
                await getattr(self, f"_{channel}")(message, s)
                self.last[channel] = {"ok": True, "ms": now_ms(), "message": "Delivered" if channel != "syslog" else
                                      "Sent. Syslog over UDP never confirms that a message arrived"}
                return self.last[channel]
            except Exception as e:  # whatever it is, it must not stop the evidence or the next message
                # The Telegram address contains the token, so never repeat the full error.
                problem = f"HTTP {e.response.status_code}" if isinstance(e, httpx.HTTPStatusError) else type(e).__name__
        self.log.warning("the %s notification failed: %s", channel, problem)
        self.last[channel] = {"ok": False, "ms": now_ms(), "message": f"Not delivered: {problem}"}
        return self.last[channel]

    async def _telegram(self, m: Row, s: dict[str, str]) -> None:
        reply = await self.http.post(f"https://api.telegram.org/bot{s['telegram_token']}/sendMessage",
                                     json={"chat_id": s["telegram_chat"], "text": plain_text(m)})
        reply.raise_for_status()

    async def _webhook(self, m: Row, s: dict[str, str]) -> None:
        body = json.dumps({"source": "faultline", **m}, ensure_ascii=False).encode()
        headers = {"content-type": "application/json"}
        if s["webhook_secret"]:  # the receiver can check that the message is really from us
            headers["x-faultline-signature"] = "sha256=" + hmac.new(
                s["webhook_secret"].encode(), body, hashlib.sha256).hexdigest()
        (await self.http.post(s["webhook_url"], content=body, headers=headers)).raise_for_status()

    async def _syslog(self, m: Row, s: dict[str, str]) -> None:
        found = await asyncio.get_running_loop().getaddrinfo(s["syslog_host"], int(s["syslog_port"]), type=socket.SOCK_DGRAM)
        family, kind, protocol, _, address = found[0]
        with socket.socket(family, kind, protocol) as out:
            out.setblocking(False)  # UDP never waits for the other side
            out.sendto(syslog_line(m.get("record") or m), address)


def configured(s: dict[str, str], channel: str) -> bool:
    return bool({"telegram": s["telegram_token"] and s["telegram_chat"], "webhook": s["webhook_url"],
                 "syslog": s["syslog_host"]}[channel])


def plain_text(m: Row) -> str:
    if m["kind"] == "test":
        return "Faultline: this is a test message. Notifications work."
    where = f" ({m['asset']})" if m["asset"] else ""
    return (f"Faultline: {m['severity']} incident {m['incident']}, {m['reason']}.\n{m['title']}{where}\n"
            "Open Faultline to respond. This chat cannot control anything.")


def syslog_line(record: dict[str, Any]) -> bytes:
    """RFC 5424, with the record as JSON. Facility 16 is "local use"."""
    level = {"critical": 2, "warning": 4}.get(record.get("severity", ""), 6)
    head = f"<{16 * 8 + level}>1 {record.get('time', '-')} faultline faultline - {record.get('rule') or '-'} -"
    return f"{head} {json.dumps(record, ensure_ascii=False)}".encode()[:8000]

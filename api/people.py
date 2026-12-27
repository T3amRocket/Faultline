"""Accounts and sessions."""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from api.db import Database, Row
from api.security import RIGHTS, hash_password, hash_token, new_password
from common.passes import Ended

SESSION_MS = 12 * 3600_000       # one shift
IDLE_MS = 2 * 3600_000           # an open tab calls in every few minutes, so only closed tabs run out
FREE_TRIES, LONGEST_WAIT_S = 5, 300
DEMO = ("operator", "analyst", "engineer", "admin")


def now_ms() -> int:
    return time.time_ns() // 1_000_000


@dataclass(frozen=True)
class Person:
    """Who is asking."""

    id: int
    username: str
    name: str
    roles: tuple[str, ...]
    must_change: bool
    two_factor: bool
    csrf: str
    session: str

    def may(self, right: str) -> bool:
        return bool(RIGHTS[right] & set(self.roles))


def start_session(db: Database, user_id: int) -> str:
    """Create a session and return the cookie value. Only its hash is stored."""
    token, now = secrets.token_urlsafe(32), now_ms()
    db.run("DELETE FROM sessions WHERE created_ms < ? OR seen_ms < ?", now - SESSION_MS, now - IDLE_MS)
    db.run("INSERT INTO sessions (token_hash, user_id, csrf, created_ms, seen_ms) VALUES (?, ?, ?, ?, ?)",
           hash_token(token), user_id, secrets.token_urlsafe(24), now, now)
    return token


def person_for(db: Database, token: str | None) -> Person | None:
    if not token:
        return None
    now, key = now_ms(), hash_token(token)
    row = db.one("SELECT u.*, s.csrf, s.seen_ms FROM sessions s JOIN users u ON u.id = s.user_id "
                 "WHERE s.token_hash = ? AND u.active = 1 AND s.created_ms > ? AND s.seen_ms > ?",
                 key, now - SESSION_MS, now - IDLE_MS)
    if row is None:
        return None
    if now - row["seen_ms"] > 60_000:
        db.run("UPDATE sessions SET seen_ms = ? WHERE token_hash = ?", now, key)
    return Person(row["id"], row["username"], row["name"], tuple(json.loads(row["roles"])), bool(row["must_change"]),
                  bool(row["totp_on"]), row["csrf"], key)


def end_sessions(db: Database, ended: Ended, where: str, *values: object) -> None:
    """End sessions at once. Their signed passes would live a little longer, so those go on a list."""
    tokens = [r["csrf"] for r in db.all(f"SELECT csrf FROM sessions WHERE {where}", *values)]  # nosec B608: fixed text
    if tokens:
        db.run(f"DELETE FROM sessions WHERE {where}", *values)  # nosec B608
        ended.add(tokens)


def wait_before_login(db: Database, tag: str) -> int:
    """Seconds until the next try. After five mistakes the wait doubles each time, up to five minutes."""
    row = db.one("SELECT count, last_ms FROM login_failures WHERE name_tag = ?", tag)
    if row is None or row["count"] < FREE_TRIES:
        return 0
    wait = min(LONGEST_WAIT_S, 2 ** (row["count"] - FREE_TRIES + 1))
    return int(max(0, -(-(row["last_ms"] + wait * 1000 - now_ms()) // 1000)))


def login_failed(db: Database, tag: str) -> int:
    """Count a mistake. Returns how many there are now."""
    return int(db.value("INSERT INTO login_failures (name_tag, count, last_ms) VALUES (?, 1, ?) "
                        "ON CONFLICT (name_tag) DO UPDATE SET count = count + 1, last_ms = excluded.last_ms "
                        "RETURNING count", tag, now_ms()))


def create_user(db: Database, username: str, name: str, roles: list[str], password: str, must_change: bool) -> int:
    """Slow on purpose, because of the password hash. Routes hash in a worker first."""
    return db.run("INSERT INTO users (username, name, roles, password, must_change, created_ms) "
                  "VALUES (?, ?, ?, ?, ?, ?)", username, name, json.dumps(roles), password, int(must_change), now_ms())


def create_demo_accounts(db: Database, data: Path) -> bool:
    """On the very first start: one account per role, each with its own random password.

    The passwords go into a local file that git ignores. There are no default
    passwords anywhere in this project.
    """
    if db.value("SELECT count(*) FROM users"):
        return False
    lines = ["Demo accounts for this computer. Created at the first start with random passwords.",
             "Change them in Settings, or delete this file once you know them.", "", "username   password"]
    with db.transaction():
        for role in DEMO:
            password = new_password()
            create_user(db, role, f"Demo {role}", [role], hash_password(password), False)
            lines.append(f"{role:<10} {password}")
        fd = os.open(data / "demo-accounts.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    return True


def public(row: Row) -> Row:
    """What other people may see about an account."""
    return {"id": row["id"], "username": row["username"], "name": row["name"], "roles": json.loads(row["roles"]),
            "active": bool(row["active"]), "two_factor": bool(row["totp_on"]), "must_change": bool(row["must_change"])}

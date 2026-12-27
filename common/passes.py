"""Signed passes: how the operator screen knows who you are without the database.

After login the API signs a short note saying who you are and what you may do.
The operator screen checks that signature by itself. So the burner stop keeps
working for someone who is already logged in, even if the API or the database
is down.

A signed note cannot be taken back. So when a session ends early, the API puts it
on a list, and everyone who checks passes looks at that list too.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from common.keys import signed_by

COOKIE = "faultline_pass"
LIFETIME_S = 10 * 60          # the web app renews it every few minutes
STOP_GRACE_S = 12 * 3600      # an old pass still stops the burner, and does nothing else


@dataclass(frozen=True)
class Pass:
    user: str
    name: str
    roles: tuple[str, ...]
    csrf: str
    issued: int
    expires: int

    def valid(self, now: float | None = None, grace: float = 0) -> bool:
        return self.issued - 60 <= (time.time() if now is None else now) < self.expires + grace

    def csrf_ok(self, token: str | None) -> bool:
        return bool(token) and hmac.compare_digest(self.csrf, token or "")


def _pack(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unpack(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue(key: Ed25519PrivateKey, user: str, name: str, roles: list[str], csrf: str, now: float | None = None) -> str:
    issued = int(time.time() if now is None else now)
    body = json.dumps(asdict(Pass(user, name, tuple(roles), csrf, issued, issued + LIFETIME_S))).encode()
    return f"{_pack(body)}.{_pack(key.sign(body))}"


class Ended:
    """The list of sessions that ended early: a logout, a new password, or an account that was changed."""

    def __init__(self, data: Path):
        self.path = data / "ended-sessions.json"
        self._seen, self._ended = 0, dict[str, int]()

    def __contains__(self, holder: object) -> bool:
        assert isinstance(holder, Pass)  # anything else is a mistake, and must not count as "still valid"
        with contextlib.suppress(OSError, ValueError):  # without the list, the pass still runs out by itself
            if (changed := self.path.stat().st_mtime_ns) != self._seen:
                self._ended, self._seen = json.loads(self.path.read_text(encoding="utf-8")), changed
        return self._name(holder.csrf) in self._ended

    def add(self, tokens: Iterable[str]) -> None:
        """Only the API writes the list. Each session is known by the fingerprint of its CSRF token."""
        now, old = int(time.time()), dict[str, int]()
        with contextlib.suppress(FileNotFoundError, ValueError):  # nobody can read a damaged list, so start a new one
            old = json.loads(self.path.read_text(encoding="utf-8"))
        new = {name: at for name, at in old.items() if now - at < LIFETIME_S + STOP_GRACE_S}
        temporary = self.path.with_suffix(".new")
        temporary.write_text(json.dumps(new | {self._name(t): now for t in tokens}), encoding="utf-8")
        for tries_left in reversed(range(20)):
            try:
                temporary.replace(self.path)
                return
            except PermissionError:  # Windows, and somebody is reading the list right now
                if not tries_left:
                    raise
                time.sleep(0.01)

    @staticmethod
    def _name(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()[:32]


def check(key: Ed25519PublicKey, text: str | None) -> Pass | None:
    """Return the pass if the signature is ours. The caller still checks the time."""
    try:
        body, signature = (_unpack(part) for part in (text or "").split("."))
        if not signed_by(key, signature, body):
            return None
        raw = json.loads(body)
        return Pass(**{**raw, "roles": tuple(raw["roles"])})
    except (ValueError, TypeError, KeyError, binascii.Error):
        return None

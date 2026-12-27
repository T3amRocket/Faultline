"""Passwords, two-factor codes, and who may do what."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from typing import Any
import secrets
import time

from cryptography.exceptions import InvalidKey, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.twofactor.totp import TOTP

ROLES = ("operator", "analyst", "engineer", "admin")

# The whole permission table. Every route names one of these rights, and the
# server checks it. The web app only uses the same list to hide buttons.
RIGHTS: dict[str, frozenset[str]] = {
    "plant.command": frozenset({"operator"}),           # checked by the operator screen, from the signed pass
    "plant.confirm": frozenset({"operator"}),
    "override.ask": frozenset({"operator"}),
    "override.approve": frozenset({"engineer"}),
    "incident.ack": frozenset({"operator", "analyst"}),
    "incident.triage": frozenset({"analyst"}),          # assign, note, escalate, close
    "evidence.export": frozenset({"analyst"}),
    "policy.propose": frozenset({"engineer"}),
    "policy.approve": frozenset({"admin"}),
    "mode.change": frozenset({"engineer", "admin"}),
    "mode.lower": frozenset({"admin"}),                 # in addition: to switch protection off, or to "only report"
    "range.use": frozenset({"engineer", "admin"}),
    "assets.edit": frozenset({"admin"}),
    "users.manage": frozenset({"admin"}),
    "settings.manage": frozenset({"admin"}),
    "audit.read": frozenset({"admin", "analyst"}),
}


def rights_of(roles: tuple[str, ...]) -> list[str]:
    return [right for right, allowed in RIGHTS.items() if allowed & set(roles)]


# ------------------------------------------------------------------ passwords

MIN_LENGTH = 12
# Argon2id is slow and needs 64 MB per guess, which makes guessing expensive.
SETTINGS: dict[str, Any] = {"length": 32, "iterations": 3, "lanes": 4, "memory_cost": 64 * 1024}


def hash_password(password: str) -> str:
    return Argon2id(salt=os.urandom(16), **SETTINGS).derive_phc_encoded(password.encode())


def password_matches(password: str, stored: str) -> bool:
    try:
        Argon2id.verify_phc_encoded(password.encode(), stored)
        return True
    except InvalidKey:
        return False


def weak(password: str, username: str) -> str | None:
    """Why this password is not good enough, or None. Length matters most."""
    if len(password) < MIN_LENGTH:
        return f"Use at least {MIN_LENGTH} characters."
    if username.lower() in password.lower():
        return "Do not use your username inside the password."
    if len(set(password)) < 6:
        return "Use more different characters."
    return None


def new_password() -> str:
    """Random, and without characters that are easy to mix up. About 98 bits."""
    letters = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(letters) for _ in range(5)) for _ in range(4))


def hash_token(token: str) -> str:
    """Session tokens are random, so a fast hash is enough here."""
    return hashlib.sha256(token.encode()).hexdigest()


# ------------------------------------------------------------------ secrets at rest

class Vault:
    """Encrypts secrets before they go into the database, so a stolen database alone is not enough."""

    def __init__(self, key: str):
        self._box = AESGCM(bytes.fromhex(key))
        self._names = hashlib.sha256(b"names" + bytes.fromhex(key)).digest()

    def tag(self, name: str) -> str:
        """Stands for a typed username that must not be readable: sometimes it is a password in the wrong field."""
        return hmac.new(self._names, name.lower().encode(), hashlib.sha256).hexdigest()

    def seal(self, secret: bytes, owner: str) -> str:
        nonce = os.urandom(12)
        return base64.b64encode(nonce + self._box.encrypt(nonce, secret, owner.encode())).decode()

    def open(self, sealed: str, owner: str) -> bytes | None:
        """`owner` must match, so a secret cannot be moved to another account."""
        try:
            raw = base64.b64decode(sealed)
            return self._box.decrypt(raw[:12], raw[12:], owner.encode())
        except (InvalidTag, ValueError):
            return None


# ------------------------------------------------------------------ two-factor codes

STEP_S = 30


def _totp(secret: bytes) -> TOTP:
    return TOTP(secret, 6, SHA1(), STEP_S)  # nosec B303: authenticator apps expect SHA-1 here


def new_totp_secret() -> bytes:
    return os.urandom(20)


def totp_uri(secret: bytes, username: str) -> str:
    return _totp(secret).get_provisioning_uri(username, "Faultline")


def check_code(secret: bytes, code: str, last_step: int, now: float | None = None) -> int | None:
    """Return the time step of a correct code, or None.

    One step before and after are fine, because clocks differ. A step that was
    used before is refused, so a code seen over your shoulder is useless.
    """
    current = int((time.time() if now is None else now) // STEP_S)
    found = None
    for step in (current - 1, current, current + 1):
        same = hmac.compare_digest(_totp(secret).generate(step * STEP_S), code.encode())
        if same and step > last_step:
            found = step
    return found


def qr_path(text: str) -> tuple[int, str]:
    """A QR code as an SVG path: (size, path). The secret never leaves this computer."""
    from reportlab.graphics.barcode.qrencoder import QRCode, QRErrorCorrectLevel

    qr = QRCode(None, QRErrorCorrectLevel.M)
    qr.addData(text)
    qr.make()
    size = qr.getModuleCount()
    return size, "".join(f"M{x},{y}h1v1h-1z" for y in range(size) for x in range(size) if qr.isDark(y, x))

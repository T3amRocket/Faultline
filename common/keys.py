"""Signing keys and the shared secret between services.

Everything lives in data/keys, which git ignores. Anyone who can read that
folder can sign as Faultline: see docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

STREAMS = ("proxy", "hmi", "api")     # each of these writes its own evidence chain
SIGNERS = ("pass", *STREAMS)          # one key each, and one for login passes


def _write_new(path: Path, content: bytes) -> None:
    """Create a file, never replace one: a new key would orphan old signatures."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(content)


def ensure_keys(data: Path) -> None:
    """Create whatever is missing. Safe to call on every start."""
    folder = data / "keys"
    folder.mkdir(parents=True, exist_ok=True)
    for name in SIGNERS:
        private, public = folder / f"{name}.private.pem", folder / f"{name}.public.pem"
        if private.exists():
            continue
        key = Ed25519PrivateKey.generate()
        _write_new(private, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                         serialization.PublicFormat.SubjectPublicKeyInfo))
    for name in ("internal.token", "totp.key"):
        if not (folder / name).exists():
            _write_new(folder / name, secrets.token_hex(32).encode())


def private_key(data: Path, name: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key((data / "keys" / f"{name}.private.pem").read_bytes(), None)
    assert isinstance(key, Ed25519PrivateKey)
    return key


def public_key(data: Path, name: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key((data / "keys" / f"{name}.public.pem").read_bytes())
    assert isinstance(key, Ed25519PublicKey)
    return key


def secret(data: Path, name: str) -> str:
    return (data / "keys" / name).read_text().strip()


def fingerprint(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def signed_by(key: Ed25519PublicKey, signature: bytes, message: bytes) -> bool:
    try:
        key.verify(signature, message)
        return True
    except InvalidSignature:
        return False

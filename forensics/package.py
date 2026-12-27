"""Everything about one incident in a single ZIP file, ready for another investigator."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any

from common.chain import MARKS, START, parse_line, snapshot
from common.keys import STREAMS, fingerprint, private_key, public_key

README = """Faultline evidence package, incident {number}

chains/         the complete evidence chains, not only the records of this incident,
                because a chain can only be checked as a whole
captures/       packet captures of this incident, for Wireshark. Faultline wrote them
                from the bytes it relayed. The network headers are rebuilt.
incident.json   the incident with its timeline
report.pdf      the same for people
manifest.json   SHA-256 of every file and the end of every chain, signed (manifest.sig)
keys/           the public keys
verify.py       checks all of this: python verify.py

verify.py also prints the fingerprints of the keys. This step is yours: compare them
with the ones on Faultline's own Forensics page, or ask the person who runs it.
Anyone can make a package that adds up, but only with other keys.
If you do not trust the sender, do not trust this verify.py either. Take your own copy
from Faultline's source code: python forensics/verify_package.py FOLDER

This shows whether anything was changed after it was recorded. It cannot show what
someone with full control of the computer did before that: such a person also
controls the signing keys.

Everything here was recorded in a simulation.
"""


def build_package(data: Path, incident: dict[str, Any], captures: list[str], report: bytes | None) -> bytes:
    """Collect the files, list their hashes, and sign that list."""
    evidence = data / "evidence"
    files: dict[str, bytes] = {
        "incident.json": json.dumps(incident, indent=2, ensure_ascii=False).encode(),
        "verify.py": (Path(__file__).parent / "verify_package.py").read_bytes()}
    if report is not None:
        files["report.pdf"] = report

    ends = {}
    for stream in STREAMS:
        copy = snapshot(evidence / stream)
        files |= {f"chains/{stream}/{name}": content for name, content in copy.items()}
        lines = [line for name, content in copy.items() if name != MARKS for line in content.splitlines(keepends=True)]
        last = (parse_line(lines[-1]) or {}) if lines else {"seq": 0, "hash": START}
        ends[stream] = {"seq": last.get("seq"), "hash": last.get("hash")}
        files[f"keys/{stream}.public.pem"] = (data / "keys" / f"{stream}.public.pem").read_bytes()
    for name in captures:
        path = evidence / "captures" / name
        if path.exists():
            files[f"captures/{name}"] = path.read_bytes()
    files["README.txt"] = README.format(number=incident["incident"]["id"]).encode()

    manifest = json.dumps({"incident": incident["incident"]["id"], "ends": ends,
                           "keys": {s: fingerprint(public_key(data, s)) for s in STREAMS},
                           "files": {n: hashlib.sha256(c).hexdigest() for n, c in sorted(files.items())}},
                          indent=2).encode()
    files["manifest.json"] = manifest
    files["manifest.sig"] = private_key(data, "api").sign(manifest).hex().encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    return out.getvalue()

"""Checks a Faultline evidence package. It needs Python and the "cryptography" library.

    python verify.py            (inside the unpacked folder)

This file does not use any Faultline code on purpose. It is a second, independent
version of the check, so you do not have to trust the program that made the package.
"""

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
except ImportError:
    sys.exit("Nothing was checked. Install the library first: python -m pip install cryptography")

UNLISTED = {"manifest.json", "manifest.sig"}  # they cannot list themselves
NONSENSE = (OSError, ValueError, KeyError, TypeError, AttributeError)  # what reading a file full of nonsense can raise
Row = dict[str, Any]


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def load_key(file: Path) -> Ed25519PublicKey:
    key = load_pem_public_key(file.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        sys.exit(f"{file.name} is not a key that Faultline uses.")
    return key


def fingerprint(key: Ed25519PublicKey) -> str:
    return sha256(key.public_bytes(Encoding.Raw, PublicFormat.Raw))[:16]


def signed(key: Ed25519PublicKey, signature: str, message: bytes) -> bool:
    try:
        key.verify(bytes.fromhex(signature), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def check_files(root: Path, manifest: Row) -> list[str]:
    """Every file must be the listed one, and nothing may have been added."""
    listed, problems = manifest["files"], []
    for name, expected in listed.items():
        path = root / name
        if not path.is_file():
            problems.append(f"{name} is missing")
        elif sha256(path.read_bytes()) != expected:
            problems.append(f"{name} was changed")
    here = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    problems += [f"{name} does not belong to this package" for name in sorted(here - set(listed) - UNLISTED)]
    return problems


def check_chain(folder: Path, key: Ed25519PublicKey, end: Row) -> list[Row]:
    """Return the records of one chain, or raise ValueError at the first thing that is wrong."""
    previous = "0" * 64
    records: list[Row] = []
    for file in sorted(folder.glob(f"events-{'[0-9]' * 9}.jsonl")):
        for line in file.read_bytes().splitlines(keepends=True):
            number, record = len(records) + 1, json.loads(line)
            if canonical(record) + b"\n" != line:  # such as a name that appears twice, once with a false text
                raise ValueError(f"record {number} is not written the way Faultline writes")
            content = {k: v for k, v in record.items() if k != "hash"}
            if record["stream"] != folder.name or record["seq"] != number or record["prev"] != previous:
                raise ValueError(f"record {number} does not continue the chain")
            if sha256(canonical(content)) != record["hash"]:
                raise ValueError(f"record {number} was changed")
            previous = record["hash"]
            records.append(record)
    if {"seq": len(records), "hash": previous} != end:
        raise ValueError(f"it ends at record {len(records)}, but the signed manifest says {end['seq']}")

    newest = 0
    marks = folder / "checkpoints.jsonl"
    for line in marks.read_bytes().splitlines() if marks.exists() else []:
        mark = json.loads(line)
        signature = mark.pop("signature")
        if not signed(key, signature, canonical(mark)):
            raise ValueError(f"the signature for record {mark['seq']} is wrong")
        if mark["seq"] > len(records) or records[mark["seq"] - 1]["hash"] != mark["hash"]:
            raise ValueError(f"record {mark['seq']} differs from its signed checkpoint")
        newest = max(newest, mark["seq"])
    if len(records) - newest > 50:
        raise ValueError("signatures are missing")
    return records


def check_incident(root: Path, incident: Row, chains: dict[str, list[Row]]) -> list[str]:
    """What the summary tells must be what the sealed records say."""
    sealed, problems = {r["hash"]: r for records in chains.values() for r in records}, []
    for entry in incident["timeline"] + incident["custody"]:
        shown = {k: v for k, v in entry.items() if k not in ("repeat", "last_ms")}  # added for the timeline
        if sealed.get(entry.get("hash")) != shown:
            problems.append(f"incident.json: \"{entry.get('title')}\" is not what the chain says")
    saved = {r["data"]["file"]: r["data"]["sha256"] for r in chains["proxy"] if r["type"] == "capture"}
    for capture in incident["captures"]:
        path = root / "captures" / Path(capture["file"]).name
        if not path.is_file():
            problems.append(f"captures/{path.name} was already missing when this package was made")
        elif sha256(path.read_bytes()) != saved.get(capture["file"]):
            problems.append(f"captures/{path.name} is not the file that was sealed when it was recorded")
    if not incident["check"]["ok"]:
        problems.append("Faultline's own check already failed when this package was made. See \"check\" in incident.json")
    return problems


def check(root: Path) -> tuple[dict[str, Ed25519PublicKey], list[str]]:
    """Returns the keys that were used, and everything that is wrong."""
    text = (root / "manifest.json").read_bytes()
    manifest = json.loads(text)
    keys = {name: load_key(root / "keys" / f"{name}.public.pem") for name in manifest["ends"]}
    chains: dict[str, list[Row]] = {}
    problems: list[str] = []
    if not signed(keys["api"], (root / "manifest.sig").read_text().strip(), text):
        problems.append("manifest.json has a wrong signature")
    problems += check_files(root, manifest)
    for name, end in manifest["ends"].items():
        try:
            chains[name] = check_chain(root / "chains" / name, keys[name], end)
            print(f"ok      chain {name}: {len(chains[name])} records")
        except NONSENSE as error:
            problems.append(f"chain {name}: {error}")
    if len(chains) == len(keys):
        problems += check_incident(root, json.loads((root / "incident.json").read_bytes()), chains)
    return keys, problems


def main(root: Path) -> int:
    try:
        keys, problems = check(root)
    except NONSENSE as error:
        print(f"BROKEN  this is not a complete package: {error!r}")
        return 1
    for problem in problems:
        print(f"BROKEN  {problem}")
    print("\nThe evidence does not add up." if problems else "\nEverything adds up, if these are Faultline's keys:")
    for name, key in keys.items():
        print(f"  {name:<6} {fingerprint(key)}")
    print("Compare them with Faultline's Forensics page. Anyone can make a package with keys of their own.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent))

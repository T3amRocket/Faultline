"""The command line: python -m faultline up | verify | backup | restore | user"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path

from common.site import ROOT, Site, data_dir
from faultline import __version__
from faultline.launcher import port_taken, run


def verify(args: argparse.Namespace) -> int:
    """Check all evidence and name the first broken record."""
    from forensics.check import check_all

    data = Path(args.data) if args.data else data_dir()
    if not (data / "keys").is_dir():
        print(f"There is no Faultline data in {data}")
        return 2
    result = check_all(data)
    for c in result["chains"]:
        print(f"{'ok    ' if c['ok'] else 'BROKEN'}  {c['stream']:<6} {c['records']:>6} records, {c['checkpoints']} "
              f"signatures, key {c['key']}")
        if not c["ok"]:
            print(f"        first broken record: {c['first_broken'] or 'unknown'}\n        {c['problem']}")
        for note in c["notes"]:
            print(f"        {note}")
    for c in result["captures"]:
        print(f"{'ok    ' if c['state'] == 'intact' else 'BROKEN'}  {c['file']} is {c['state']}")
    copy = result["copy"]
    print(f"{'ok    ' if copy['ok'] else 'BROKEN'}  the database holds a copy of {copy['records']} records"
          + (f"\n        {copy['problem']}" if copy["problem"] else ""))
    print("\nEverything adds up." if result["ok"] else "\nThe evidence was changed.")
    return 0 if result["ok"] else 1


def write_as_api(data: Path, title: str, message: str, kind: str, severity: str = "info") -> None:
    """Add a record to the chain of the API, while that is not running."""
    from common.chain import ChainWriter
    from common.events import make_event
    from common.keys import private_key

    chain = ChainWriter(data / "evidence" / "api", "api", private_key(data, "api"))
    chain.append(make_event(type="action", layer="person", severity=severity, action="logged", title=title, message=message,
                            data={"kind": kind}))
    chain.checkpoint()


def backup(args: argparse.Namespace) -> int:
    """Copy everything into one ZIP file. Works while Faultline runs."""
    from api.db import Database
    from common.chain import snapshot
    from common.keys import STREAMS

    data, evidence = data_dir(), data_dir() / "evidence"
    target = Path(args.file or ROOT / "backups" / f"faultline-backup-{time.strftime('%Y%m%d-%H%M%S')}.zip").resolve()
    if target.exists():
        print(f"{target} exists already.")
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    unfinished = target.with_name(target.name + ".part")  # only a complete backup gets the real name
    with tempfile.TemporaryDirectory() as folder, zipfile.ZipFile(unfinished, "w", zipfile.ZIP_DEFLATED) as z:
        # The database first. If evidence arrives meanwhile, the copy is only ahead, never behind.
        if (data / "faultline.db").exists():
            db, copy = Database(data / "faultline.db"), Path(folder) / "faultline.db"
            db.copy_to(copy)
            db.close()
            z.write(copy, "faultline.db")
        finished = {path.name for path in (evidence / "captures").glob("*.pcap")}
        chains = {stream: snapshot(evidence / stream) for stream in STREAMS}
        for stream, files in chains.items():
            for name, content in files.items():
                z.writestr(f"evidence/{stream}/{name}", content)
        sealed = b"".join(chains["proxy"].values())
        for path in sorted(data.rglob("*")):
            name = path.relative_to(data).as_posix()
            if not path.is_file() or path.suffix in (".jsonl", ".new", ".part") or name.startswith(("logs/", "faultline.db")):
                continue
            if path.suffix == ".pcap" and path.name not in finished and path.name.encode() not in sealed:
                continue  # it was finished after we copied the records, so its own record is not in this backup
            z.writestr(name, path.read_bytes())
    unfinished.rename(target)
    print(f"Saved {target}\nKeep it as safe as the data folder. It holds the signing keys, the password hashes, the key of "
          "the\ntwo-factor secrets, and the first passwords of the demo accounts if that file still exists.")
    return 0


def restore(args: argparse.Namespace) -> int:
    """Put a backup back. The current data is kept beside it, never deleted."""
    from api.db import Database
    from api.people import end_sessions
    from common.chain import read_records
    from common.keys import STREAMS
    from common.passes import Ended

    data, replaced = data_dir(), "There was no data before."
    if port_taken(Site.load()):
        print("Stop Faultline first.")
        return 1
    try:
        with zipfile.ZipFile(args.file) as z:
            good = {"faultline.db", *(f"keys/{s}.private.pem" for s in STREAMS)} <= set(z.namelist())
            good = good and z.testzip() is None  # reads every file in it
    except (OSError, zipfile.BadZipFile, zlib.error):
        good = False
    if not good:
        print("This is not a Faultline backup, or it is damaged. Nothing was changed.")
        return 1
    with zipfile.ZipFile(args.file) as z:
        if any(data.iterdir()):
            ends = {}
            for stream in STREAMS:
                for number, record in read_records(data / "evidence" / stream):
                    ends[stream] = f"{stream} {number} ({(record or {}).get('hash', 'unreadable')[:16]})"
            replaced = f"The newest records before that were: {', '.join(ends.values()) or 'none'}."
            old = data.with_name(f"{data.name}-before-restore-{time.strftime('%Y%m%d-%H%M%S')}")
            try:
                data.rename(old)
            except PermissionError:
                print(f"Another program still uses a file in {data}. Close it and try again. Nothing was changed.")
                return 1
            print(f"The current data is now in {old}")
        z.extractall(data)  # zipfile removes ".." and absolute paths
    # Going back to an older state must leave a trace, or a restore would be a way to lose records quietly.
    write_as_api(data, "Backup restored", f"The data was replaced with {Path(args.file).name}. {replaced}", "restore", "warning")
    db = Database(data / "faultline.db")
    end_sessions(db, Ended(data), "1")  # somebody may have been locked out since the backup was made
    db.close()
    print("Restored. Everyone has to log in again. Check it with: python -m faultline verify")
    return 0


def user(args: argparse.Namespace) -> int:
    """Create an account, or give an existing one a new password. For when nobody can log in."""
    from api.db import Database
    from api.people import create_user, end_sessions
    from api.security import Vault, hash_password, new_password
    from common.keys import ensure_keys, secret
    from common.passes import Ended

    if port_taken(Site.load()):
        print("Stop Faultline first. While it runs, an admin can do this in Settings.")
        return 1
    data = data_dir()
    ensure_keys(data)
    db, password = Database(data / "faultline.db"), new_password()
    row = db.one("SELECT id FROM users WHERE username = ?", args.name)
    if row:
        db.run("UPDATE users SET password = ?, must_change = 1, totp_on = 0, totp_secret = NULL, active = 1 WHERE id = ?",
               hash_password(password), row["id"])
        db.run("DELETE FROM login_failures WHERE name_tag = ?", Vault(secret(data, "totp.key")).tag(args.name))
        end_sessions(db, Ended(data), "user_id = ?", row["id"])
    elif args.roles:
        create_user(db, args.name, args.name, args.roles, hash_password(password), must_change=True)
    else:
        db.close()
        print("This account does not exist. To create it, add for example: --roles analyst")
        return 1
    db.close()
    write_as_api(data, "Account reset" if row else "Account created", f"{args.name}, on the command line.", "account")
    print(f"First password for {args.name}: {password}\nIt has to be changed at the first login.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m faultline", description="Faultline: your HMI can lie. Physics can't.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    up = commands.add_parser("up", help="start everything on this computer")
    up.add_argument("--no-browser", action="store_true", help="do not open the web page")
    up.set_defaults(work=lambda a: run(open_browser=not a.no_browser))
    check = commands.add_parser("verify", help="check that no evidence was changed")
    check.add_argument("data", nargs="?", help="the data folder, if it is not ./data")
    check.set_defaults(work=verify)
    save = commands.add_parser("backup", help="save everything into one ZIP file")
    save.add_argument("file", nargs="?")
    save.set_defaults(work=backup)
    back = commands.add_parser("restore", help="put a backup back")
    back.add_argument("file")
    back.set_defaults(work=restore)
    person = commands.add_parser("user", help="create an account or reset its password")
    person.add_argument("name")
    person.add_argument("--roles", nargs="+", choices=["operator", "analyst", "engineer", "admin"])
    person.set_defaults(work=user)
    args = parser.parse_args()
    return int(args.work(args))


if __name__ == "__main__":
    sys.exit(main())

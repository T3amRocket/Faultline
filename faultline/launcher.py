"""Starts every service on this computer. No Docker needed.

Each service is its own process, as it would be its own machine in a real plant.
If one crashes, the others carry on and the launcher starts it again.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field

from common.keys import ensure_keys
from common.site import ROOT, Site, data_dir

SERVICES = {"plant": "Boiler", "gateway": "Field gateway", "plc": "PLC", "faultline.proxy": "Faultline proxy",
            "hmi": "Operator screen", "attacks": "Attack lab", "api": "API and web app"}


@dataclass
class Child:
    module: str
    process: subprocess.Popen[bytes] | None = None
    ready: threading.Event = field(default_factory=threading.Event)
    failures: int = 0
    next_try: float = 0.0


class Launcher:
    def __init__(self, extra_env: dict[str, str] | None = None, modules: tuple[str, ...] = tuple(SERVICES)):
        self.env = os.environ | {"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1", "PYTHONUTF8": "1"} | (extra_env or {})
        self.children = {m: Child(m) for m in modules}
        self.stopping = False

    def start(self, module: str, again: bool = False) -> None:
        child = self.children[module]
        env = self.env | ({"FAULTLINE_RESTARTED": "1"} if again else {})
        child.ready.clear()
        if child.process and child.process.stdin:
            child.process.stdin.close()  # the line to the one that died
        child.process = subprocess.Popen(
            [sys.executable, "-m", module, "--attached"], cwd=ROOT, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            # Its own group, so Ctrl+C reaches the launcher first and we can stop in order.
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))

        def listen(process: subprocess.Popen[bytes]) -> None:
            assert process.stdout
            with process.stdout as lines:
                for line in lines:
                    if line.strip() == b"READY":
                        child.ready.set()

        threading.Thread(target=listen, args=(child.process,), daemon=True).start()

    def up(self, timeout: float = 60) -> list[str]:
        """Start everything and wait until all services say they are ready. Returns those that failed."""
        for module in self.children:
            self.start(module)
        deadline = time.monotonic() + timeout
        while late := [c for c in self.children.values() if not c.ready.is_set()]:
            died = [c for c in late if c.process and c.process.poll() is not None]
            if died or time.monotonic() > deadline:
                return [c.module for c in died or late]
            time.sleep(0.05)
        return []

    def watch(self) -> list[str]:
        """Restart services that died. Returns the names of those that did."""
        died = []
        for module, child in self.children.items():
            if self.stopping or child.process is None:
                continue
            if child.process.poll() is not None and time.monotonic() >= child.next_try:
                died.append(module)
                child.failures += 1
                child.next_try = time.monotonic() + min(30, 2**child.failures)
                self.start(module, again=True)
        return died

    def stop(self, module: str, gently: bool = True) -> None:
        """Stop one service for good. Closing its stdin asks it to finish cleanly."""
        child = self.children[module]
        process, child.process = child.process, None
        if process is None:
            return
        if gently and process.stdin:
            process.stdin.close()
            try:
                process.wait(6)
            except subprocess.TimeoutExpired:
                pass
        if process.poll() is None:
            process.kill()
            process.wait(5)
        if process.stdin:
            process.stdin.close()

    def down(self) -> None:
        self.stopping = True
        for child in self.children.values():
            if child.process and child.process.stdin:
                child.process.stdin.close()
        deadline = time.monotonic() + 6
        for child in self.children.values():
            if child.process:
                try:
                    child.process.wait(max(0.1, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    child.process.kill()


def port_taken(site: Site) -> str | None:
    """Is another copy already running?"""
    for host, port in (*((site.browser_host, site.browser_port(name)) for name in ("web", "hmi", "truth")),
                       (site.address("faultline", "ops"), site.modbus_port)):
        with socket.socket() as s:
            try:
                s.bind((host, port))
            except OSError:
                return f"{host}:{port}"
    return None


def run(open_browser: bool = True) -> int:
    site, data = Site.load(), data_dir()
    if taken := port_taken(site):
        print(f"{taken} is already in use, by another program or by Faultline in another window.")
        return 1
    ensure_keys(data)
    launcher = Launcher()
    print("Starting Faultline...")
    try:
        if failed := launcher.up():
            print(f"Did not start: {', '.join(SERVICES[m] for m in failed)}. The reason is above, and in {data / 'logs'}.")
            return 1
        address = f"http://{site.browser_host}:{site.browser_port('web')}"
        print(f"\n  Faultline is running at {address}")
        accounts = data / "demo-accounts.txt"
        if accounts.exists():
            print(f"  Demo accounts are in {accounts}")
        print("  Press Ctrl+C to stop.\n")
        if open_browser:
            import webbrowser

            webbrowser.open(address)
        while True:
            time.sleep(1)
            for module in launcher.watch():
                print(f"  {SERVICES[module]} stopped unexpectedly and was started again.")
    except KeyboardInterrupt:
        print("Stopping...")
        return 0
    finally:
        launcher.down()

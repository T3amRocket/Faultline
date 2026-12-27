"""Drives a real browser, for the tests that no other test can replace.

Edge and Chrome can be steered over a WebSocket (the DevTools protocol). That needs no extra
package: we already use `websockets`. The browser starts without a window and with an empty
profile, so it never sees anybody's own cookies.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

from websockets.sync.client import connect

PLACES = (*(Path(os.environ.get(v, "")) / p for v in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")
            for p in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe")),
          Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))
NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge")
START_S = 60  # a new browser takes its time on a busy computer, above all when several start at once
PATIENCE_S = 30  # how long to wait for something on the page. Only a failure ever takes this long
OPTIONS = ("--headless=new", "--remote-debugging-port=0", "--no-first-run", "--disable-background-networking",
           "--disable-component-update", "--disable-sync", "--disable-extensions", "--hide-scrollbars", "about:blank")

# Finds one visible element by the text that a person sees or a screen reader says.
FIND = """(what) => {
  const named = (n) => [n.innerText, n.ariaLabel, n.placeholder, n.title, n.labels?.[0]?.childNodes[0]?.textContent]
    .some((name) => name?.trim() === what);
  const all = /^([.#[]|dialog )/.test(what) ? document.querySelectorAll(what)
    : [...document.querySelectorAll("button, a, summary, input, select, textarea, [role=option], h1, h2, h3")].filter(named);
  return [...all].find((n) => n.checkVisibility({ visibilityProperty: true }));
}"""


def installed() -> str | None:
    """The path of a browser that can be steered, or None."""
    found = (str(p) for p in PLACES if p.is_absolute() and p.exists())
    return next(found, None) or next(filter(None, map(shutil.which, NAMES)), None)


class Page:
    """One browser with one page. Use it with `with`."""

    def __init__(self, width: int = 1280, height: int = 800):
        self.size = width, height
        self.problems: list[str] = []  # script errors, and everything that the browser refused for safety
        self.dialogs = 0
        self._number = 0

    def __enter__(self) -> Page:
        self.profile = tempfile.mkdtemp(prefix="faultline-browser-")
        self.process = subprocess.Popen([str(installed()), f"--user-data-dir={self.profile}", *OPTIONS],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.socket = connect(self._address(), max_size=None, proxy=None, open_timeout=START_S,
                                  ping_interval=None)  # a busy browser is not a dead one
            for part in ("Page", "Runtime", "Log"):
                self.call(f"{part}.enable")
            self.resize(*self.size)
            self.call("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(Path(self.profile) / "saved"))
        except BaseException:
            self.__exit__()  # nobody else stops the browser when `with` never begins
            raise
        return self

    def _address(self) -> str:
        """Where the page can be steered. Asks again until the browser has started and answers."""
        port_file, end = Path(self.profile) / "DevToolsActivePort", time.monotonic() + START_S
        while time.monotonic() < end:
            with contextlib.suppress(OSError, ValueError):  # not there yet, or too busy to answer
                port = port_file.read_text().split("\n")[0]
                with urllib.request.urlopen(f"http://127.0.0.1:{int(port)}/json/list", timeout=10) as reply:
                    for page in json.load(reply):
                        if page["type"] == "page":
                            return str(page["webSocketDebuggerUrl"])
            time.sleep(0.05)
        raise RuntimeError("the browser did not start")

    def __exit__(self, *_: object) -> None:
        self.process.kill()
        self.process.wait()
        shutil.rmtree(self.profile, ignore_errors=True)

    # ---- the protocol
    def call(self, method: str, **params: Any) -> dict[str, Any]:
        self._number += 1
        self.socket.send(json.dumps({"id": self._number, "method": method, "params": params}))
        while True:
            message = json.loads(self.socket.recv(timeout=30))
            if message.get("id") == self._number:
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error']['message']}")
                return dict(message["result"])
            self._note(message)

    def _note(self, message: dict[str, Any]) -> None:
        kind, p = message.get("method"), message.get("params", {})
        if kind == "Runtime.exceptionThrown":
            details = p["exceptionDetails"]
            self.problems.append(details.get("exception", {}).get("description") or details["text"])
        elif kind == "Log.entryAdded" and p["entry"]["level"] == "error" and p["entry"]["source"] != "network":
            self.problems.append(p["entry"]["text"])
        elif kind == "Page.javascriptDialogOpening":
            self.dialogs += 1

    def js(self, expression: str) -> Any:
        """Run something in the page and return its value. Waits for a promise."""
        answer = self.call("Runtime.evaluate", expression=expression, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in answer:
            raise RuntimeError(answer["exceptionDetails"]["exception"].get("description", expression))
        return answer["result"].get("value")

    # ---- what a person does
    def go(self, url: str) -> None:
        self.call("Page.navigate", url=url)

    def wait(self, expression: str, seconds: float = PATIENCE_S) -> bool:
        """Until the expression is true. Returns False when the time is up."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.js(f"Boolean({expression})"):
                return True
            time.sleep(0.05)
        return False

    def sees(self, text: str, seconds: float = PATIENCE_S) -> bool:
        return self.wait(f"document.body?.innerText.includes({json.dumps(text)})", seconds)

    @property
    def text(self) -> str:
        return str(self.js("document.body.innerText"))

    def _spot(self, what: str, seconds: float) -> tuple[float, float]:
        """The middle of an element, once it is there and nothing lies on top of it."""
        look = f"""(() => {{
          const node = ({FIND})({json.dumps(what)});
          if (!node) return null;
          node.scrollIntoView({{ block: "center", inline: "center", behavior: "instant" }});
          const box = node.getBoundingClientRect(), x = box.x + box.width / 2, y = box.y + box.height / 2;
          const top = document.elementFromPoint(x, y);
          return top && node.contains(top) && !node.disabled ? [x, y] : null;
        }})()"""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if spot := self.js(look):
                return spot[0], spot[1]
            time.sleep(0.05)
        raise AssertionError(f"nobody can click on {what!r}. The page says:\n{self.text[:1500]}")

    def click(self, what: str, seconds: float = PATIENCE_S) -> None:
        """A real mouse click. `what` is a visible text or label, or a CSS selector (starting with . # [ or dialog)."""
        x, y = self._spot(what, seconds)
        for kind in ("mousePressed", "mouseReleased"):
            self.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)

    def fill(self, what: str, value: str) -> None:
        """Click into a field and replace what is in it."""
        self.click(what)
        self.js("document.activeElement.select?.()")
        if value:
            self.call("Input.insertText", text=value)
        else:
            self.key("Delete", 46)

    def key(self, name: str, code: int = 0, text: str = "") -> None:
        for kind in ("keyDown", "keyUp"):
            self.call("Input.dispatchKeyEvent", type=kind, key=name, windowsVirtualKeyCode=code, text=text)

    def downloads(self) -> dict[str, bytes]:
        """The files that this page has saved, by name. Without those that are still being written."""
        return {p.name: p.read_bytes() for p in Path(self.profile, "saved").glob("*")
                if p.suffix not in (".crdownload", ".tmp")}

    # ---- how it looks
    def resize(self, width: int, height: int, scale: float = 1) -> None:
        self.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=scale, mobile=False)

    def dark(self, on: bool) -> None:
        wanted = [{"name": "prefers-color-scheme", "value": "dark" if on else "light"}]
        self.call("Emulation.setEmulatedMedia", features=wanted)

    def picture(self) -> bytes:
        """What the page looks like now, as a PNG."""
        return base64.b64decode(self.call("Page.captureScreenshot", format="png")["data"])

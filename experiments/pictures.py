"""Take the pictures for the README:  python -m experiments.pictures   (about three minutes)

Starts a fresh copy of Faultline, lets the demo accounts work with it, and photographs the
real web app in a browser without a window. Nothing is drawn by hand. Only the GIF gets a line
of text on top, so that everybody knows what is going on.
"""

from __future__ import annotations

import io
import sys
import time

from PIL import Image, ImageDraw, ImageFont

from experiments.report import DOCS
from tests.browser import Page, installed
from tests.stack import EVERYTHING, Browser, Stack

COPY = 61  # the tests and the other experiments use other numbers
WIDTH, HEIGHT = 1200, 780
LIVE = "document.querySelector('.top')?.innerText.includes('Live')"
People = dict[str, Browser]


def login(page: Page, stack: Stack, people: People, role: str) -> None:
    page.go(stack.origin)
    if page.wait(LIVE, 3):  # somebody else is still logged in
        page.click(".menu > button")
        page.click("Log out")
    page.fill("Username", role)
    page.fill("Password", people[role].password)
    page.click("Log in")
    if not page.wait(LIVE):
        raise RuntimeError(f"the login as {role} did not work")


def go(page: Page, screen: str) -> None:
    page.js(f"location.hash = '#/{screen}'")
    time.sleep(2)


def photograph(page: Page, name: str) -> None:
    (DOCS / "img" / f"{name}.png").write_bytes(page.picture())
    print(f"docs/img/{name}.png", flush=True)


# --------------------------------------------------------------- pictures

def a_working_day(stack: Stack, people: People) -> tuple[int, int]:
    """A refused command and a proposed policy. Returns the numbers of the incident and of the policy version."""
    operator, analyst, engineer = people["operator"], people["analyst"], people["engineer"]
    operator.command(pressure_sp=16)
    if not stack.wait_for(lambda: any(e.get("rule") == "C-01" for e in stack.events()), 5):
        raise RuntimeError("the dangerous command was not refused")
    refused = next(e["seq"] for e in stack.events() if e.get("rule") == "C-01")
    time.sleep(1)
    operator.post("/overrides", {"seq": refused, "reason": "We want to test the safety valve"}).raise_for_status()
    asked = operator.get("/overrides").json()[0]
    engineer.post(f"/overrides/{asked['id']}/reject").raise_for_status()
    incident = asked["incident_id"]
    for text in ("/assign analyst", "Called the operator. It was a planned test, nobody has broken in."):
        analyst.post(f"/incidents/{incident}/messages", {"text": text}).raise_for_status()

    text = engineer.get("/policy").json()["active"]["text"].replace("untrusted_timeout_s: 120", "untrusted_timeout_s: 90")
    comment = "Somebody is always near the boiler now, so 90 seconds are enough"
    version = engineer.post("/policy", {"text": text, "comment": comment}).raise_for_status().json()["number"]
    return incident, version


# ------------------------------------------------------------------ film

def caption(picture: bytes, title: str, text: str) -> Image.Image:
    page = Image.open(io.BytesIO(picture)).convert("RGB")
    frame = Image.new("RGB", (page.width, page.height + 64), "#191919")
    frame.paste(page, (0, 64))
    bold, normal = (ImageFont.truetype(f"segoeui{kind}.ttf", 26) for kind in ("b", ""))
    draw = ImageDraw.Draw(frame)
    draw.text((24, 13), title, "white", bold)
    draw.text((24 + draw.textlength(title, bold) + 14, 13), text, "#d8d8d4", normal)
    return frame.resize((960, round(frame.height * 960 / frame.width)), Image.Resampling.LANCZOS)


def film(page: Page, stack: Stack, people: People) -> None:
    """The same attack twice, without and with protection. One picture per second, shown five times as fast."""
    watch, frames, times = stack.watch(), [], []
    for mode, title in (("off", "Protection off."), ("protect", "Protection on.")):
        people["engineer"].post("/range/reset").raise_for_status()
        people["admin"].post("/mode", {"mode": mode, "reason": "For the pictures in the README"}).raise_for_status()
        time.sleep(20)
        watch.forget()
        seen, begin = len(stack.events()), time.monotonic()
        people["engineer"].post("/range/start/A1").raise_for_status()
        second = after = 0
        while after < 10 and second < 60:  # until something happened, and a little longer
            time.sleep(max(0.0, begin + second - time.monotonic()))
            noticed = any(e.get("rule") == "P-01" for e in stack.events()[seen:])
            if watch.trip:
                text = "Too little water: the boiler shut itself down. The operator saw a rising level."
            elif noticed:
                text = "Faultline noticed the lie. The controller now uses the estimate."
            else:
                text = f"The level sensor has been lying for {second} seconds." if second > 1 else "The attack begins."
            if watch.trip and not after:
                photograph(page, "truth")
            after += bool(watch.trip or noticed)
            frames.append(caption(page.picture(), title, text))
            times.append(200)
            second += 1
        times[-1] = 3000
    watch.stop()
    # A GIF has few colours. Choose them from the first picture and from the last one of each half.
    sample = Image.new("RGB", (frames[0].width, frames[0].height * 3))
    for i, n in enumerate((0, times.index(3000), -1)):
        sample.paste(frames[n], (0, i * frames[0].height))
    colours = sample.quantize(128, dither=Image.Dither.NONE)
    first, *others = (f.quantize(palette=colours, dither=Image.Dither.NONE) for f in frames)
    file = DOCS / "img" / "demo.gif"
    first.save(file, save_all=True, append_images=others, duration=times, loop=0, optimize=True)
    print(f"docs/img/demo.gif: {len(frames)} pictures, {file.stat().st_size / 1e6:.1f} MB", flush=True)


def main() -> int:
    if not installed():
        print("This needs Chrome or Edge.")
        return 1
    stack = Stack(COPY, EVERYTHING)
    with stack, Page(WIDTH, HEIGHT) as page:
        page.dark(False)
        people = {role: stack.login(role) for role in ("operator", "analyst", "engineer", "admin")}
        login(page, stack, people, "operator")
        go(page, "screen")
        time.sleep(40)  # so that the charts have a history
        photograph(page, "operator")

        incident, version = a_working_day(stack, people)
        login(page, stack, people, "analyst")
        go(page, f"incidents/{incident}")
        photograph(page, "incidents")
        people["engineer"].post("/range/reset").raise_for_status()  # so that the scan is an incident of its own
        people["engineer"].post("/range/start/A4").raise_for_status()
        time.sleep(8)
        go(page, "traffic")
        page.click("Flagged")
        page.click("[aria-selected]")  # the newest message
        photograph(page, "traffic")

        login(page, stack, people, "admin")
        go(page, f"policy/{version}")
        photograph(page, "policy")
        go(page, "truth")
        page.resize(WIDTH, 900)
        film(page, stack, people)

        time.sleep(35)  # a capture ends 30 seconds after the last alert
        login(page, stack, people, "analyst")
        go(page, "forensics")
        page.click("Check everything now")
        page.wait("document.querySelector('.card .body').innerText.includes('records')")
        # The capture ends half a minute after the alert. Shortly before that, both levels are far apart.
        page.js("""(() => { const s = document.querySelector("input[type=range]");
          s.value = Number(s.max) - 10000; s.dispatchEvent(new Event("input")); })()""")
        page.resize(WIDTH, 1000)
        time.sleep(1)
        photograph(page, "forensics")
        problems = page.problems
    stack.delete()
    print(f"errors in the page: {problems or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

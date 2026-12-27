"""The web app in a real browser: what people see, and what happens when they click."""

import json
import time
import unittest
from typing import ClassVar

from tests.browser import Page, installed
from tests.stack import EVERYTHING, Stack

SCREENS = {"incidents": "Incidents", "screen": "Operator screen", "truth": "Truth view", "traffic": "Traffic",
           "assets": "Assets and network", "policy": "Policy", "forensics": "Forensics", "range": "Attack range",
           "analytics": "Analytics", "settings": "Settings and audit log"}
LIVE = "document.querySelector('.top')?.innerText.includes('Live')"


@unittest.skipUnless(installed(), "neither Chrome nor Edge is installed")
class BrowserCase(unittest.TestCase):
    """The base for the classes below. Each has its own copy of the system and its own browser."""

    number: ClassVar[int]
    stack: ClassVar[Stack]
    passwords: ClassVar[dict[str, str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.stack = Stack(cls.number, EVERYTHING)
        cls.stack.__enter__()
        cls.addClassCleanup(cls.stack.__exit__)
        lines = (cls.stack.data / "demo-accounts.txt").read_text(encoding="utf-8").splitlines()
        cls.passwords = {parts[0]: parts[1] for parts in map(str.split, lines) if len(parts) > 1}

    def setUp(self) -> None:
        self.page = Page()
        self.page.__enter__()
        self.addCleanup(self.page.__exit__)
        self.addCleanup(lambda: self.assertEqual(self.page.problems, [], "errors in the page"))

    def open(self, screen: str) -> None:
        self.page.js(f"location.hash = '#/{screen}'")
        self.assertTrue(self.page.wait(
            f"document.querySelector('.top h1')?.innerText === {json.dumps(SCREENS[screen.split('/')[0]])}"
            " && !document.querySelector('main .loading')"), f"{screen} did not open:\n{self.page.text[:800]}")

    def login(self, role: str, screen: str = "incidents") -> None:
        self.page.go(f"{self.stack.origin}/#/{screen}")
        self.assertTrue(self.page.wait("document.querySelector('input[name=username]')"), "no login page")
        self.page.fill("Username", role)
        self.page.fill("Password", self.passwords[role])
        self.page.click("Log in")
        self.assertTrue(self.page.wait(LIVE), f"the login did not work:\n{self.page.text[:800]}")

    def _change_person(self, name: str, password: str = "") -> None:
        self.page.click(".menu > button")
        self.page.click("Log out")
        self.assertTrue(self.page.wait("document.querySelector('input[name=username]')"))
        self.page.fill("Username", name)
        self.page.fill("Password", password or self.passwords[name])
        self.page.click("Log in")
        self.assertTrue(self.page.wait(f"{LIVE} || document.body.innerText.includes('Choose your own')"), self.page.text)


class EveryScreen(BrowserCase):
    number = 53

    def test_all_screens_for_everyone(self) -> None:
        page = self.page
        self.stack.login("engineer").post("/range/start/A1")  # so that the screens have something to show
        for role in ("operator", "analyst", "engineer", "admin"):
            self.login(role)
            for screen, title in SCREENS.items():
                with self.subTest(role=role, screen=screen):
                    if screen == "range" and role in ("operator", "analyst"):
                        self.assertFalse(page.js("Boolean(document.querySelector('.rail a[href=\"#/range\"]'))"))
                        continue
                    self.open(screen)
                    self.assertNotIn("could not be loaded", page.text)
                    self.assertTrue(page.js("document.title").endswith(f"{title} – Faultline"), page.js("document.title"))
            page.click(".menu > button")
            page.click("Log out")
            self.assertTrue(page.wait("document.querySelector('input[name=username]')"))

    def test_nothing_sticks_out(self) -> None:
        """On a phone and on a small laptop, no screen may be wider than the window. Not even with an alarm on."""
        self.stack.login("engineer").post("/range/start/A1")
        self.login("admin")
        for width, height in ((360, 740), (1024, 700)):
            self.page.resize(width, height)
            for screen in SCREENS:
                with self.subTest(width=width, screen=screen):
                    self.open(screen)
                    time.sleep(0.2)
                    wide = self.page.js("""[...document.querySelectorAll('.top, .top > *, .banner, main, .page, .page > *')]
                      .filter((n) => n.checkVisibility() && n.getBoundingClientRect().right > innerWidth + 1)
                      .map((n) => n.className || n.tagName)""")
                    self.assertEqual(wide, [])


class Working(BrowserCase):
    number = 54

    def test_operator_and_analyst(self) -> None:
        page = self.page
        self.login("operator", "screen")
        with self.subTest("a value is sent, and the box is empty again"):
            page.fill("New level setpoint in %", "52")
            page.click("Set")  # the pressure comes first, and its box is empty: the browser asks for a value
            self.assertFalse(page.sees("The PLC accepted", 1))
            page.js("[...document.querySelectorAll('.setting')][1].requestSubmit()")
            self.assertTrue(page.sees("now 52.0 %"), page.text)
        with self.subTest("an empty box for the valve is not a zero"):
            before = len(self.stack.events("hmi"))
            page.fill("Valve position in manual, in percent", "")
            page.click("Manual")
            time.sleep(1)
            self.assertEqual(len(self.stack.events("hmi")), before, "nothing may be sent")
        with self.subTest("a dangerous command is refused with the reason, and the box keeps what was typed"):
            page.fill("New pressure setpoint in bar", "16")
            page.click("Set")
            self.assertTrue(page.sees("Open incidents"), page.text)
            self.assertEqual(page.js("document.querySelector('.setting input').value"), "16")
        with self.subTest("the refused command is one click away, and the operator can ask for an override"):
            page.click("Open incidents")
            page.click("Ask to send it anyway")
            page.fill("Why is it needed?", "Test of the <b>safety</b> valve")
            page.click("Ask an engineer")
            self.assertTrue(page.sees("Override wanted"))
            self.assertTrue(page.sees("<b>safety</b>"), "text from a person is shown as text, never as HTML")
        with self.subTest("somebody else logs in with the same browser: this page may not go on as the operator"):
            page.js("window.old = true")
            self._login_elsewhere("analyst")
            page.js("document.dispatchEvent(new Event('visibilitychange'))")
            self.assertTrue(page.wait(f"!window.old && {LIVE}"))
        with self.subTest("the analyst works on the incident"):
            page.click("Acknowledge")
            self.assertTrue(page.wait("document.querySelector('.storyhead').innerText.includes('Acknowledged')"))
            page.fill("Message", "<img src=x onerror=alert(1)>")
            page.click("Send")
            self.assertTrue(page.sees("<img src=x onerror=alert(1)>"))
            self.assertEqual(page.dialogs, 0, "a note may never run as code")
            page.click("Close")
            page.fill("Cause", "It was a test")
            page.click("Close incident")
            self.assertTrue(page.sees("Verdict"))
        with self.subTest("open details stay open while new entries arrive"):
            self.open("incidents/1")
            page.click("Details")
            self.stack.login("analyst").post("/incidents/1/messages", {"text": "/note something new"})
            self.assertTrue(page.wait("document.querySelector('.entries').innerText.includes('something new')"))
            self.assertTrue(page.js("document.querySelector('.entries details').open"))

    def test_traffic(self) -> None:
        page, first = self.page, "document.querySelector('.traffic tbody tr').innerText"
        self.login("operator", "traffic")
        with self.subTest("a paused list stands still, whatever is filtered"):
            page.click("Pause")
            before = page.js(first)
            time.sleep(1)
            page.click("Commands")
            page.click("All")
            self.assertEqual(page.js(first), before)
            page.click("Continue")
            self.assertTrue(page.wait(f"{first} !== {json.dumps(before)}"))
        with self.subTest("a click on a moving list opens that message, byte by byte"):
            page.click(".traffic tbody tr")
            self.assertTrue(page.sees("Request, as bytes"))

    def _login_elsewhere(self, role: str) -> None:
        """What happens when somebody uses another tab: the same cookies, another login."""
        body = json.dumps({"username": role, "password": self.passwords[role]})
        self.page.js("fetch('/api/v1/login', {method: 'POST', headers: {'content-type': 'application/json'}, "
                     f"body: {json.dumps(body)}}}).then((r) => r.status)")


class Trouble(BrowserCase):
    number = 55

    def test_the_burner_stop_always_works(self) -> None:
        page, stack = self.page, self.stack
        self.login("operator", "truth")
        with self.subTest("after a second login in another tab"):
            body = json.dumps({"username": "operator", "password": self.passwords["operator"]})
            page.js("fetch('/api/v1/login', {method: 'POST', headers: {'content-type': 'application/json'}, "
                    f"body: {json.dumps(body)}}}).then((r) => r.status)")
            self.open("screen")
            page.click("Stop the burner")
            self.assertTrue(page.sees("Burner off"), page.text)
            page.click("Start the burner")
            page.click("Start")
            self.assertTrue(page.wait("!document.querySelector('.mimic').textContent.includes('Burner off')"))
        self.open("truth")
        stack.launcher.stop("api", gently=False)
        with self.subTest("while the web server is down"):
            self.assertTrue(page.sees("may be wrong now"))
            page.js("location.hash = '#/screen'")
            self.assertTrue(page.sees("This screen has its own connection"), page.text)
            page.fill("New pressure setpoint in bar", "16")
            page.click("Set")
            self.assertTrue(page.sees("Open incidents"), page.text)
            page.click("Stop the burner")
            self.assertTrue(page.sees("Burner off"), page.text)
        with self.subTest("a screen that cannot be loaded says so, and trying again does not lose the page"):
            page.js("location.hash = '#/analytics'")
            self.assertTrue(page.sees("The server does not answer"))
            page.click("Try again")
            time.sleep(1)
            self.assertIn("The server does not answer", page.text)
        with self.subTest("logging out is not possible now, and says so"):
            page.click(".menu > button")
            page.click("Log out")
            self.assertTrue(page.sees("You are still logged in"))
        page.problems = [p for p in page.problems if "dynamically imported module" not in p]
        stack.launcher.start("api", again=True)
        with self.subTest("when it is back, the page goes on by itself"):
            self.assertTrue(page.wait(LIVE, 20))
        with self.subTest("it tells what happened in between"):
            self.assertTrue(page.sees("New incident: Dangerous command"), page.text)
        with self.subTest("the time without readings is a gap in the chart, not a straight line"):
            self.open("truth")
            line = page.js("document.querySelector('.chart .line').getAttribute('d')")
            self.assertGreaterEqual(line.count("M"), 2)
        with self.subTest("and the screen that failed can be opened"):
            page.js("location.hash = '#/analytics'")
            if page.sees("Try again", 2):  # some browsers remember that a file could not be loaded
                page.click("Try again")
            self.assertTrue(page.sees("Requests blocked"))


class Deciding(BrowserCase):
    number = 56

    def test_policy_people_and_settings(self) -> None:
        page = self.page
        self.login("engineer", "policy")
        with self.subTest("the engineer proposes a change"):
            page.click("Propose a change")
            text = page.js("document.querySelector('.editor').value")
            page.js(f"document.querySelector('.editor').value = {json.dumps(text.replace('[0, 20]', '[0, 19]'))}")
            page.click("Check")
            self.assertTrue(page.sees("This policy is valid"))
            page.click("Propose")
            page.fill("Why is this change needed?", "Lower the limit")
            page.click("dialog .solid")
            self.assertTrue(page.sees("Someone else has to approve this"), page.text)
            self.assertFalse(page.js("Boolean([...document.querySelectorAll('button')].find(b => b.innerText === 'Approve'))"))
        self._change_person("admin")
        with self.subTest("the admin sees the change, and approves exactly that"):
            self.open("policy")
            page.click(".versions a")
            self.assertTrue(page.sees("compared with version 1"))
            self.assertIn("[0, 19]", page.js("document.querySelector('.diff .added').innerText"))
            page.click("Approve")
            self.assertTrue(page.sees("Version 2, active"), page.text)
        with self.subTest("a new person gets a first password, and has to change it"):
            self.open("settings/people")
            page.click("Add a person")
            page.fill("Name", "Nora New")
            page.fill("Username", "nora")
            page.click("Add")
            self.assertTrue(page.sees("First password for Nora New"))
            first = page.js("document.querySelector('dialog input').value")
            page.click("I have noted it")
            self.assertTrue(page.sees("has to choose a password"))
        with self.subTest("a QR code can be read by a phone in the dark theme too"):
            page.dark(True)
            self.open("settings/account")
            page.click("Set it up")
            self.assertTrue(page.wait("document.querySelector('.qr path')"))
            self.assertEqual(page.js("getComputedStyle(document.querySelector('.qr')).backgroundColor"), "rgb(255, 255, 255)")
            self.assertEqual(page.js("getComputedStyle(document.querySelector('.qr path')).fill"), "rgb(0, 0, 0)")
            page.click("Cancel")
        with self.subTest("notifications: a secret is never shown again, and a channel can be switched off"):
            self.open("settings/notifications")
            page.fill("Address", "http://127.0.0.1:9/hook/very-secret")
            page.click("Save")
            self.assertTrue(page.sees("An address at 127.0.0.1 is saved"), page.text)
            self.assertNotIn("very-secret", page.js("document.documentElement.outerHTML"))
            page.fill("Host", "still-typing.example")
            page.click("Send a test")
            self.assertTrue(page.sees("Not delivered"))
            self.assertEqual(page.js("document.querySelector('[name=syslog_host]').value"), "still-typing.example")
            page.click("Switch off")
            self.assertTrue(page.sees("Gets a JSON message by POST"))
        self._change_person("nora", first)
        with self.subTest("the first password is only good for choosing a new one"):
            self.assertTrue(page.sees("Choose your own password"))
            page.fill("The password you were given", first)
            page.fill("Your new password", "a short sentence works well")
            page.click("Save and continue")
            self.assertTrue(page.wait(LIVE), page.text)


class Investigating(BrowserCase):
    number = 57

    def test_from_the_alert_to_the_report(self) -> None:
        page = self.page
        self.stack.login("engineer").post("/range/start/A3")  # the hacked screen sends a dangerous command
        self.login("analyst", "incidents/1")
        with self.subTest("the incident goes to a colleague, and is escalated"):
            page.click("Assign")
            self.assertTrue(page.wait("document.querySelector('dialog select')"))
            page.js("document.querySelector('dialog select').value = 'operator'")
            page.click("dialog .solid")
            self.assertTrue(page.sees("Assigned to Demo operator"), page.text)
            page.click("Escalate")
            page.fill("Reason", "Somebody else controls the screen")
            page.click("dialog .solid")
            self.assertTrue(page.sees("Open, escalated"), page.text)
        with self.subTest("half a minute later the packets are there, and their replay raises the same alert"):
            self.open("forensics/1")
            self.assertTrue(page.sees("No packets for this incident yet"), page.text)
            analyst = self.stack.login("analyst")
            self.assertTrue(self.stack.wait_for(lambda: analyst.get("/incidents/1").json()["captures"], 45))
            page.click("Look again")
            self.assertTrue(page.sees("raises the same alerts that were recorded: C-01"), page.text)
            self.assertTrue(page.sees("analyst viewed capture-"), page.text)  # looking at it is written down at once
            page.click("Play")
            self.assertTrue(page.wait("(s => s.value - s.min > 1000)(document.querySelector('input[type=range]'))"))
        with self.subTest("the report and the package can be taken away, and that is written down"):
            page.click("Report (PDF)")
            self.assertTrue(page.sees("analyst exported the report"))
            page.click("Evidence package (ZIP)")
            self.assertTrue(page.sees("analyst exported the evidence package"))
            page.click("All records (JSON)")
            files: dict[str, bytes] = {}

            def all_saved() -> bool:  # by kind, because some browsers add a file of their own (downloads.htm)
                files.update({name.split(".")[-1]: content for name, content in page.downloads().items()})
                return {"pdf", "zip", "jsonl"} <= files.keys()

            self.assertTrue(self.stack.wait_for(all_saved, 20), list(files))
            self.assertEqual((files["pdf"][:4], files["zip"][:4]), (b"%PDF", b"PK\x03\x04"))
            self.assertIn("C-01", [json.loads(line).get("rule") for line in files["jsonl"].splitlines()])
        with self.subTest("a change in a capture is noticed"):
            page.click("Check everything now")
            self.assertTrue(page.sees("Everything adds up"))
            capture = next((self.stack.data / "evidence" / "captures").glob("*.pcap"))
            content = bytearray(capture.read_bytes())
            content[-1] ^= 1
            capture.write_bytes(content)
            page.click("Check everything now")
            self.assertTrue(page.sees("The evidence was changed"))
            self.assertIn(capture.name, page.js("document.querySelector('.tag.critical').parentElement.innerText"))
        self._change_person("admin")
        with self.subTest("a list that loads slowly does not pull people back to it"):
            self.open("truth")
            page.js("""(() => { const real = window.fetch; window.fetch = async (...a) => {
                if (String(a[0]?.url ?? a[0]).includes("/incidents?")) await new Promise((go) => setTimeout(go, 1500));
                return real(...a); }; })()""")
            page.js("location.hash = '#/incidents'")
            self.assertTrue(page.wait("document.querySelector('.inbox')"))
            self.open("assets")
            time.sleep(2)
            self.assertEqual(page.js("location.hash"), "#/assets")
        with self.subTest("a device gets a name and a note"):
            self.open("assets")
            page.click("Describe Attack lab")
            page.fill("Name", "Old laptop")
            page.fill("Note", "It should not be here")
            page.click("Save")
            self.assertTrue(page.wait("document.querySelector('main table').innerText.includes('It should not be here')"))


del BrowserCase  # it has no tests of its own

if __name__ == "__main__":
    unittest.main()

"""Pull the plug on one part at a time. The boiler must stay safe, and nothing may be lost."""

import contextlib
import ctypes
import io
import json
import os
import socket
import subprocess
import sys
import time
import unittest
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import httpx

from common.site import ROOT
from faultline import launcher
from tests.stack import EVERYTHING, Stack


class WithoutTheWebApp(unittest.TestCase):
    def test_everything_keeps_working(self) -> None:
        with Stack(9, EVERYTHING) as stack:
            operator, watch = stack.login("operator"), stack.watch()
            time.sleep(2)
            stack.launcher.stop("api", gently=False)

            with self.subTest("dangerous commands are still blocked"):
                self.assertEqual(operator.command(pressure_sp=16).status_code, 409)
                self.assertEqual(operator.command(pressure_sp=10.5).status_code, 200)
            with self.subTest("an operator who is logged in can still stop the burner"):
                self.assertEqual(operator.stop_burner().status_code, 200)
                self.assertTrue(stack.wait_for(lambda: watch.real["burner"] < 1, 8))

            stack.launcher.start("api", again=True)
            self.assertTrue(stack.wait_for(stack.launcher.children["api"].ready.is_set, 15))
            with self.subTest("the API catches up on what it missed"):
                self.assertEqual(operator.login("operator", operator.password).status_code, 200)
                self.assertTrue(stack.wait_for(lambda: operator.get("/incidents").json()["incidents"], 5))
                titles = [i["title"] for i in operator.get("/incidents").json()["incidents"]]
                self.assertIn("Dangerous command", " ".join(titles))
            watch.stop()
            self.assertTrue(all(stack.verify(s).ok for s in ("proxy", "hmi", "api")))


class WithoutFaultline(unittest.TestCase):
    def test_killed_in_the_middle_of_an_attack(self) -> None:
        with Stack(10) as stack, stack.lab() as lab:
            watch = stack.watch()
            time.sleep(3)
            lab.post("/range/start/A1").raise_for_status()
            self.assertTrue(stack.wait_for(lambda: any(e.get("rule") == "P-01" for e in stack.events()), 12))
            time.sleep(1)
            with stack.proxy() as proxy:
                self.assertEqual(proxy.get("/live?after=0").json()["state"]["state"], "level_untrusted")

            stack.launcher.stop("faultline.proxy", gently=False)
            killed = time.time()
            with self.subTest("the PLC notices the missing heartbeat and stops the burner"):
                self.assertTrue(stack.wait_for(lambda: watch.real["burner"] < 1, 10, 0.05))
                print("burner off", round(time.time() - killed, 1), "s after Faultline was killed")
                self.assertIsNone(watch.trip)

            stack.launcher.start("faultline.proxy", again=True)
            self.assertTrue(stack.wait_for(stack.launcher.children["faultline.proxy"].ready.is_set, 20))
            with self.subTest("a restart does not count as all clear"), stack.proxy() as proxy:
                self.assertTrue(stack.wait_for(
                    lambda: proxy.get("/live?after=0").json()["state"]["state"] == "safe_stop", 5))
                time.sleep(2)
                self.assertLess(watch.real["burner"], 1)
            with self.subTest("the evidence survived the crash"):
                self.assertTrue(stack.verify().ok, stack.verify().problem)
            watch.stop()


class WithoutThePlc(unittest.TestCase):
    def test_silence_and_return(self) -> None:
        with Stack(11) as stack, stack.proxy() as proxy:
            watch = stack.watch()
            time.sleep(2)
            stack.launcher.stop("plc", gently=False)
            with self.subTest("Faultline says so, and so does the operator screen"):
                self.assertTrue(stack.wait_for(
                    lambda: any("PLC" in e["title"] and e["severity"] == "critical" for e in stack.events()), 6))
                self.assertFalse(proxy.get("/live?after=0").json()["state"]["plc_answers"])
                self.assertTrue(stack.wait_for(lambda: watch.screen["banner"]["kind"] == "lost", 5))
            with self.subTest("without commands, the burner goes out by itself"):
                self.assertTrue(stack.wait_for(lambda: watch.real["burner"] < 1, 10))
            stack.launcher.start("plc", again=True)
            with self.subTest("it comes back with the burner off, and says that too"):
                self.assertTrue(stack.wait_for(lambda: proxy.get("/live?after=0").json()["state"]["plc_answers"], 10))
                self.assertTrue(stack.wait_for(lambda: watch.screen["banner"]["kind"] == "stopped", 5))
            watch.stop()

    def test_the_launcher_restarts_what_dies(self) -> None:
        with Stack(12) as stack:
            child = stack.launcher.children["gateway"]
            assert child.process
            child.process.kill()
            child.process.wait(5)
            self.assertEqual(stack.launcher.watch(), ["gateway"])
            self.assertTrue(stack.wait_for(child.ready.is_set, 10))
            self.assertEqual(stack.launcher.watch(), [])


class WithoutTheGateway(unittest.TestCase):
    def test_no_commands_no_fire(self) -> None:
        """Everything between the PLC and the boiler goes through the gateway, also the order to stop."""
        with Stack(58) as stack, stack.proxy() as proxy, stack.lab() as lab:
            watch = stack.watch()
            time.sleep(3)
            stack.launcher.stop("gateway", gently=False)
            with self.subTest("the burner goes out"):
                self.assertTrue(stack.wait_for(lambda: watch.real["burner"] < 1, 15))
            with self.subTest("Faultline and the operator screen say that something is wrong"):
                self.assertTrue(stack.wait_for(lambda: watch.screen["banner"]["kind"] == "alarm", 5))
                self.assertTrue(stack.wait_for(lambda: "The PLC stopped the burner" in [e["title"] for e in stack.events()], 5))
            with self.subTest("an attack that needs the gateway cannot run, and says so"):
                lab.post("/range/start/A1")
                self.assertTrue(stack.wait_for(lambda: "A1 could not run" in lab.get("/range").json()["log"][-1]["text"], 5))
            stack.launcher.start("gateway", again=True)
            self.assertTrue(stack.wait_for(stack.launcher.children["gateway"].ready.is_set, 15))
            with self.subTest("it stays off until somebody starts it"):
                time.sleep(4)
                self.assertTrue(proxy.get("/live").json()["state"]["plc_answers"])
                self.assertLess(watch.real["burner"], 1)
                self.assertIsNone(watch.trip)
            watch.stop()


class TheStartProgram(unittest.TestCase):
    def test_from_the_first_line_to_a_closed_window(self) -> None:
        stack = Stack(59)  # only for its addresses and its folder
        up = [sys.executable, "-m", "faultline", "up", "--no-browser"]
        window = subprocess.Popen(up, cwd=ROOT, env=stack.launcher.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  text=True, encoding="utf-8")
        assert window.stdout
        with window, window.stdout as lines:
            said = next((line for line in lines if "running at" in line), "")
            self.assertIn(stack.origin, said)
            self.assertEqual(httpx.get(f"{stack.origin}/api/v1/health", trust_env=False).status_code, 200)
            with self.subTest("a second one says why it does not start"):
                second = subprocess.run(up, cwd=ROOT, env=stack.launcher.env, capture_output=True, text=True, timeout=30)
                self.assertEqual(second.returncode, 1)
                self.assertIn("already in use", second.stdout)
            window.kill()  # like closing the window: it has no time to stop anything
        with self.subTest("nothing is left running, and every chain is closed properly"):
            self.assertTrue(stack.wait_for(lambda: not self.listening(stack), 15))
            for stream in ("proxy", "hmi", "api"):
                self.assertEqual((stack.verify(stream).ok, stack.verify(stream).unsigned), (True, 0), stream)

    def test_what_it_says(self) -> None:
        with self.subTest("a port of the web pages is taken"):
            for page in ("web", "hmi", "truth"):
                stack = Stack(59)
                with self.taken(stack.site.browser_host, stack.site.browser_port(page)):
                    code, said, _ = self.start(stack)
                self.assertEqual((code, "already in use" in said, "Starting" in said), (1, True, False), said)
        with self.subTest("one part does not start, and only that one is blamed"):
            stack = Stack(59)
            with self.taken(stack.site.address("plant", "field"), stack.site.modbus_port):
                code, said, _ = self.start(stack)
            self.assertEqual(code, 1)
            self.assertIn("Did not start: Boiler. The reason is above, and in", said)
            log = json.loads((stack.data / "logs" / "plant.log").read_text(encoding="utf-8"))
            self.assertIn("could not start", log["message"])
            self.assertIn("OSError", log["error"])
        with self.subTest("one part crashes, and then somebody presses Ctrl+C"):
            stack = Stack(59)
            code, said, browser = self.start(stack, crash="api")
            self.assertEqual(code, 0)
            browser.assert_called_once_with(stack.origin)
            for line in (f"running at {stack.origin}", f"Demo accounts are in {stack.data / 'demo-accounts.txt'}",
                         "API and web app stopped unexpectedly and was started again.", "Stopping..."):
                self.assertIn(line, said)
            for stream in ("proxy", "hmi", "api"):
                self.assertEqual((stack.verify(stream).ok, stack.verify(stream).unsigned), (True, 0), stream)

    @staticmethod
    @contextlib.contextmanager
    def taken(host: str, port: int) -> Iterator[None]:
        with socket.socket() as s:
            s.bind((host, port))
            s.listen()
            yield

    @staticmethod
    def start(stack: Stack, crash: str = "") -> tuple[int, str, mock.Mock]:
        """Run the start command inside this program, so that "Ctrl+C" can come at the right moment."""
        started: list[launcher.Launcher] = []
        ticks = 0

        def make() -> launcher.Launcher:
            started.append(real())
            return started[-1]

        def sleep(seconds: float) -> None:
            nonlocal ticks
            if seconds != 1:  # still starting
                return wait(seconds)
            ticks += 1
            if ticks > 1:
                raise KeyboardInterrupt
            process = started[0].children[crash].process
            assert process
            process.kill()
            process.wait()

        real, wait, screen = launcher.Launcher, time.sleep, io.StringIO()
        with mock.patch.dict(os.environ, stack.launcher.env), mock.patch.object(launcher, "Launcher", make), \
                mock.patch.object(time, "sleep", sleep), mock.patch("webbrowser.open") as browser, \
                contextlib.redirect_stdout(screen):
            code = launcher.run()
        return code, screen.getvalue(), browser

    @staticmethod
    def listening(stack: Stack) -> list[str]:
        """The browser ports that are still taken."""
        taken = []
        for name in ("web", "hmi", "truth"):
            with socket.socket() as s, contextlib.suppress(OSError):
                s.settimeout(0.5)
                s.connect((stack.site.browser_host, stack.site.browser_port(name)))
                taken.append(name)
        return taken


class FirstStop(unittest.TestCase):
    def test_it_works_after_a_restart(self) -> None:
        """The burner stop has its own connection, which is hardly ever used. After a restart of
        the other side that connection is dead, and nobody notices before the button is pressed."""
        with Stack(50) as stack, stack.operator() as operator, stack.proxy() as proxy:
            watch = stack.watch()
            time.sleep(2)
            operator.post("/hmi/burner/stop").raise_for_status()  # now both stop connections are open
            for name in ("plc", "faultline.proxy"):
                with self.subTest(restarted=name):
                    stack.launcher.stop(name, gently=False)
                    stack.launcher.start(name, again=True)
                    self.assertTrue(stack.wait_for(stack.launcher.children[name].ready.is_set, 20))
                    beats: set[int] = set()
                    self.assertTrue(stack.wait_for(lambda beats=beats: self.reads_again(proxy, beats), 10))
                    reply = operator.post("/hmi/command", json={"settings": {"burner_enable": 1}})
                    self.assertEqual(reply.status_code, 200, reply.text)
                    self.assertTrue(stack.wait_for(lambda: watch.real["burner"] > 10, 8, 0.1))
                    reply = operator.post("/hmi/burner/stop")
                    self.assertEqual(reply.status_code, 200, reply.text)
                    self.assertTrue(stack.wait_for(lambda: watch.real["burner"] < 1, 8, 0.1))
            watch.stop()

    @staticmethod
    def reads_again(proxy: httpx.Client, beats: set[int]) -> bool:
        """After a quick restart, the last reading from before it still counts as fresh for a moment.
        So wait until the heartbeat of the PLC moves: only a new reading can do that."""
        with contextlib.suppress(httpx.TransportError):  # it is still starting
            state = proxy.get("/live").json()["state"]
            if state["plc_answers"] and state["fresh"]:
                beats.add(state["reported"]["heartbeat"])
        return len(beats) > 1


@contextlib.contextmanager
def locked(files: list[Path]) -> Iterator[None]:
    """Hold files the way some backup programs do: others may read them, but not write."""
    if sys.platform != "win32":
        raise OSError("only Windows locks files like this")
    read, share_read, open_existing = 0x80000000, 1, 3
    kernel = ctypes.WinDLL("kernel32")
    kernel.CreateFileW.restype = ctypes.c_void_p
    held = [kernel.CreateFileW(str(f), read, share_read, None, open_existing, 0, None) for f in files]
    assert -1 not in held and ctypes.c_void_p(-1).value not in held
    try:
        yield
    finally:
        for handle in held:
            kernel.CloseHandle(ctypes.c_void_p(handle))


@unittest.skipUnless(os.name == "nt", "locks files the Windows way")
class LockedEvidence(unittest.TestCase):
    def test_nothing_stops_and_nothing_is_lost(self) -> None:
        with Stack(51) as stack, stack.operator() as operator, stack.proxy() as proxy:
            watch = stack.watch()
            time.sleep(2)
            operator.post("/hmi/command", json={"settings": {"pressure_sp": 10.5}}).raise_for_status()
            files = [f for s in ("proxy", "hmi") for f in (stack.data / "evidence" / s).glob("*.jsonl")]
            with locked([*files, stack.data / "policy" / "devices.json"]):
                reply = operator.post("/hmi/command", json={"settings": {"pressure_sp": 16}})
                self.assertEqual(reply.status_code, 409, "still blocked")
                self.assertEqual(operator.post("/hmi/burner/stop").status_code, 200)
                self.assertTrue(stack.wait_for(lambda: watch.real["burner"] < 1, 8, 0.1), "and a stop still works")
                time.sleep(3)  # longer than ten failures of the fastest task
                self.assertEqual(proxy.get("/live").json()["state"]["unwritten"], 1)
                self.assertEqual(stack.launcher.watch(), [], "no service gave up")
            self.assertTrue(stack.wait_for(lambda: not proxy.get("/live").json()["state"]["unwritten"], 5))
            self.assertEqual([e["title"] for e in stack.events()][-2:], ["Dangerous command", "Evidence was written late"])
            self.assertTrue(stack.wait_for(  # the operator screen writes its own records, a moment later
                lambda: stack.events("hmi")[-1]["title"] == "Evidence was written late", 10))
            self.assertEqual([e["title"] for e in stack.events("hmi")][-4:], [
                "Operator command", "Command refused", "Operator command", "Evidence was written late"])
            self.assertTrue(stack.verify("proxy").ok and stack.verify("hmi").ok)
            watch.stop()


class Reset(unittest.TestCase):
    def test_an_old_false_reading_does_not_survive_a_reset(self) -> None:
        """Right after a reset the PLC still holds the last false level for a moment. Faultline must not
        start its estimate from that number. Both resets are sent at the same time here. That is harsher
        than in the app, where the boiler comes first."""
        with (Stack(18) as stack, stack.lab() as lab, stack.gateway() as gateway, stack.proxy() as proxy,
              ThreadPoolExecutor(1) as pool):
            def alarms() -> int:
                return sum(e.get("rule") == "P-01" for e in stack.events())

            for n in range(5):
                time.sleep(0.5)
                gateway.post("/tamper", json={"mode": "bias", "rate": 10}).raise_for_status()  # a big lie, quickly
                self.assertTrue(stack.wait_for(lambda n=n: alarms() == n + 1, 5, 0.1), f"round {n + 1}: not noticed")
                time.sleep(1 + n * 0.04)  # Faultline looks five times a second: hit another moment each time
                boiler = pool.submit(lab.post, "/range/reset")
                proxy.post("/reset", json={"user": "test"}).raise_for_status()
                boiler.result().raise_for_status()
                time.sleep(1.8)
                self.assertEqual(alarms(), n + 1, f"round {n + 1}: a false alarm after the reset")


class Evidence(unittest.TestCase):
    def test_tampering_while_it_runs(self) -> None:
        """Somebody edits a record that was already written."""
        with Stack(13, EVERYTHING) as stack:
            operator = stack.login("operator")
            time.sleep(1)
            operator.command(pressure_sp=16)
            self.assertTrue(stack.wait_for(lambda: operator.get("/incidents").json()["incidents"], 5))
            path = next((stack.data / "evidence" / "proxy").glob("events-*"))
            text = path.read_text(encoding="utf-8")
            number = next(json.loads(line)["seq"] for line in text.splitlines() if "C-01" in line)
            path.write_text(text.replace("1600", "1100"), encoding="utf-8", newline="\n")
            result = operator.get("/forensics/check").json()  # everyone may check, not only analysts
            self.assertFalse(result["ok"])
            chain = next(c for c in result["chains"] if c["stream"] == "proxy")
            self.assertEqual(chain["first_broken"], number)


if __name__ == "__main__":
    unittest.main()

"""The proxy without a network: what happens when things overlap, or when something fails.

Faultline reads the PLC five times a second. Commands, confirmations and resets can
arrive while such a reading is still on its way. Its numbers are then already old.
"""

import asyncio
import itertools
import json
import logging
import os
import shutil
import tempfile
import threading
import time
import unittest
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from common import modbus
from common.chain import read_records, verify
from common.keys import ensure_keys, public_key
from common.site import CONFIG, Site
from faultline.proxy.policy import policy_hash
from faultline.proxy.response import RETRY_S
from faultline.proxy.server import BadOrder, Proxy, _bad_order
from forensics.check import check_all
from forensics.pcap import read_pcap
from forensics.replay import Start, rebuild
from plant.model import Boiler
from plc.softplc import SoftPlc

SITE = Site.load()
FRONT = (SITE.address("faultline", "ops"), SITE.modbus_port)
BACK, PLC = (SITE.address("faultline", "control"), 40_000), (SITE.address("plc", "control"), SITE.modbus_port)
HMI, LAPTOP = SITE.address("hmi", "ops"), SITE.address("attack_lab", "ops")
STOP, START = (1028, [0]), (1028, [1])
POLICY = (CONFIG / "policy.yaml").read_text(encoding="utf-8")
STRICT = POLICY.replace("pressure_sp: [0, 20]", "pressure_sp: [0, 11]")


class Gate:
    """Holds one message back until the test opens it. So the order of things never depends on a clock."""

    def __init__(self) -> None:
        self.reached, self.opened = asyncio.Event(), asyncio.Event()

    async def wait(self) -> None:
        self.reached.set()
        await self.opened.wait()


class Wire:
    """Stands in for the connection to the PLC. A gate can hold back the answer with the settings, or a burner start."""

    unit = 1

    def __init__(self, plc: SoftPlc):
        self.plc = plc
        self.settings_gate: Gate | None = None
        self.start_gate: Gate | None = None
        self.tap: Any = lambda *_: None  # the packet capture
        self.numbers = itertools.count()

    async def read(self, address: int, count: int) -> Sequence[int]:
        pdu = modbus.read_request(address, count)
        return modbus.parse_reply(modbus.parse_request(pdu), await self.send(pdu))

    async def write(self, address: int, values: Sequence[int]) -> None:
        await self.send(modbus.write_request(address, values))

    async def send(self, pdu: bytes) -> bytes:
        request, number = modbus.parse_request(pdu), next(self.numbers)
        self.tap(True, BACK, PLC, modbus.Frame(number, 1, pdu).encode())
        await asyncio.sleep(0)
        if self.start_gate and request.writes == {1028: 1}:
            await self.start_gate.wait()
        try:
            reply = modbus.reply_for(request, self.plc.handle(request))
        except modbus.ModbusError as e:
            reply = modbus.exception_reply(request.function, e.code)
        await asyncio.sleep(0)
        if self.settings_gate and request.is_read and request.address == 1024:
            await self.settings_gate.wait()
        self.tap(False, BACK, PLC, modbus.Frame(number, 1, reply).encode())
        return reply


class Phone:
    """Stands in for the sending half of a connection."""

    def __init__(self, address: str):
        self.address, self.sent, self.closed = address, b"", False

    def get_extra_info(self, name: str) -> tuple[str, int]:
        return (self.address, 50_000) if name == "peername" else FRONT

    def write(self, data: bytes) -> None:
        self.sent += data

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        pass


def message(pdu: bytes, number: int = 1, unit: int = 1) -> bytes:
    return modbus.Frame(number, unit, pdu).encode()


GOOD = message(modbus.write_request(1024, [1100]))
# What is wrong, in the words of the alert, and the bytes. All but the last carry a good command behind them.
BROKEN = {
    "the protocol number must be 0": GOOD[:3] + b"\x07" + GOOD[4:] + GOOD,
    "the length field is out of range": GOOD[:4] + b"\x7f\xff" + GOOD[6:] + GOOD,
    "unit 9 does not exist here": message(modbus.write_request(1024, [1100]), unit=9) + GOOD,
    "the counts in a multiple write do not match its length": message(bytes.fromhex("10040000020300010002")) + GOOD,
    "the connection closed in the middle of a message": GOOD[:9],
}


class ProxyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        asyncio.get_running_loop().slow_callback_duration = 1  # a start reads and writes many files
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data = Path(folder.name)
        ensure_keys(self.data)
        self.log = logging.getLogger("test_proxy")
        self.log.disabled = True  # some tests break things on purpose
        self.plc = SoftPlc()
        self.wire, self.boiler = Wire(self.plc), Boiler(1)
        self.proxy = self.start()
        self.addCleanup(lambda: self.proxy.finish())
        await self.look(10)

    def start(self) -> Proxy:
        proxy = Proxy(SimpleNamespace(data=self.data, site=SITE, log=self.log))  # type: ignore[arg-type]
        proxy.main_link = proxy.read_link = proxy.stop_link = self.wire  # type: ignore[assignment]
        proxy.callers = SITE.callers("faultline", "ops", "modbus")
        # A busy computer can need longer than the real limits allow. Only the test of these limits wants them short.
        policy = proxy.engine.policy
        patient = policy.timing.model_copy(update={"check_ms": 5000, "state_age_s": 30})
        proxy.engine.policy = policy.model_copy(update={"timing": patient})
        self.wire.tap = proxy._tap
        proxy._notice(HMI)
        return proxy

    async def restart(self) -> None:
        self.proxy.finish()
        self.proxy = self.start()
        await self.look(10)

    async def open_the_doors(self) -> None:
        """The rest of the start, with everything but the sockets."""
        service: Any = self.proxy.service
        service.web, service.every, service.spawn, service.token = mock.AsyncMock(), mock.Mock(), mock.Mock(), ""
        with mock.patch.object(asyncio, "start_server", mock.AsyncMock()):
            await self.proxy.start()

    def order(self, text: str) -> Any:
        """The body of a request to the control API."""
        async def body() -> bytes:
            return text.encode()

        return SimpleNamespace(body=body)

    async def look(self, times: int) -> None:
        for _ in range(times):
            self.plc.cycle(self.boiler.sensors().__dict__)
            await self.proxy.poll()

    async def send(self, address: int, values: list[int]) -> int:
        """Send a command as the operator screen. Returns 0, or the exception code."""
        pdu = modbus.write_request(address, values)
        reply = await self.proxy.answer(HMI, modbus.parse_request(pdu), pdu)
        return reply[1] if reply[0] & 0x80 else 0

    async def call(self, source: str, data: bytes) -> Phone:
        """Connect as this device, send these bytes and hang up."""
        reader, phone = asyncio.StreamReader(), Phone(source)
        reader.feed_data(data)
        reader.feed_eof()
        await self.proxy.client(reader, phone)  # type: ignore[arg-type]
        return phone

    def records(self) -> list[dict[str, Any]]:
        return [e for _, e in read_records(self.data / "evidence" / "proxy") if e]

    def rules(self) -> list[str]:
        """The rules behind the recorded alerts, without R-10 for a new device."""
        return [e["rule"] for e in self.records() if e.get("rule", "R-10") != "R-10"]


class WhoMayLower(ProxyTest):
    async def test_only_an_admin_can_lower_the_protection(self) -> None:
        async def set_mode(mode: str, may_lower: bool) -> int:
            text = f'{{"mode": "{mode}", "user": "x", "may_lower": {str(may_lower).lower()}}}'
            return int((await self.proxy.post_mode(self.order(text))).status_code)

        for start, wanted, engineer in (("protect", "monitor", 403), ("protect", "off", 403), ("monitor", "off", 403),
                                        ("off", "monitor", 200), ("off", "protect", 200), ("monitor", "protect", 200)):
            with self.subTest(start=start, wanted=wanted):
                self.assertIn(await set_mode(start, True), (200, 409))  # 409: it is on that already
                self.assertEqual(self.proxy.engine.mode, start)
                self.assertEqual(await set_mode(wanted, False), engineer)
                self.assertEqual(self.proxy.engine.mode, start if engineer == 403 else wanted)
                self.assertIn(await set_mode(wanted, True), (200, 409))
                self.assertEqual(self.proxy.engine.mode, wanted, "an admin always can")


class Messages(ProxyTest):
    async def test_a_connection_that_breaks(self) -> None:
        reader, phone = asyncio.StreamReader(), Phone(HMI)
        reader.feed_data(GOOD * 2)
        with mock.patch.object(Phone, "drain", side_effect=ConnectionResetError):
            await self.proxy.client(reader, phone)  # type: ignore[arg-type]
        self.assertEqual((phone.closed, self.proxy.connected[HMI]), (True, 0))
        self.assertEqual(self.plc.get("pressure_sp"), 11, "the first command had already gone through")

    async def test_a_broken_message_ends_the_connection(self) -> None:
        """Nobody can tell where the next message starts. A good command behind it could be a part of it."""
        for mode in ("protect", "off"):
            self.proxy.engine.mode = mode
            for data in BROKEN.values():
                phone = await self.call(LAPTOP, data)
                self.assertEqual((phone.sent, phone.closed), (b"", True))
        self.assertEqual(self.plc.get("pressure_sp"), 10)
        found = [e for e in self.records() if e.get("rule") == "R-01"]
        self.assertEqual([e["message"].split(": ")[1].split(". ")[0] for e in found], [*BROKEN], "and none in the mode off")
        self.assertEqual({(e["severity"], e["action"]) for e in found}, {("warning", "blocked")})
        for e, data in zip(found, BROKEN.values(), strict=True):
            sent = bytes.fromhex(e["request"]["raw"])
            self.assertTrue(sent and data.startswith(sent), "the alert shows what arrived")

    async def test_the_packets_alone_raise_the_same_alarms(self) -> None:
        await self.call(HMI, message(modbus.write_request(1024, [1600])))
        scan = [modbus.read_request(a, 8) for a in range(1000, 1064, 8)] + [bytes([43, 14, 1, 0])] * 2
        await self.call(LAPTOP, b"".join(message(pdu, n) for n, pdu in enumerate(scan)))
        await self.call(LAPTOP, GOOD)
        for data in BROKEN.values():
            await self.call(LAPTOP, data)
        await self.look(3)
        self.proxy._finish_capture(stopping=True)
        packets = read_pcap(next((self.data / "evidence" / "captures").glob("*.pcap")))
        again = rebuild(packets, POLICY, Start(), SITE)
        self.assertEqual([a["rule"] for a in again["alarms"]], self.rules())
        self.assertLessEqual({"C-01", "R-01", "R-02", "R-03", "R-07", "R-08"}, set(self.rules()))


class Overlap(ProxyTest):
    async def slow_look(self) -> asyncio.Task[None]:
        """Start a reading, and return while its second half (the settings) is still on the way."""
        self.wire.settings_gate = Gate()
        task = asyncio.ensure_future(self.proxy.poll())
        await self.wire.settings_gate.reached.wait()
        return task

    async def arrive(self, reading: asyncio.Task[None]) -> None:
        """Now the rest of that reading arrives."""
        assert self.wire.settings_gate
        self.wire.settings_gate.opened.set()
        self.wire.settings_gate = None
        await reading

    async def meanwhile(self, work: Any) -> asyncio.Task[Any]:
        """Start this too, and let it run until it has to wait for the reading."""
        task: asyncio.Task[Any] = asyncio.ensure_future(work)
        for _ in range(5):
            await asyncio.sleep(0)
        self.assertFalse(task.done(), "it has to wait for the reading")
        return task

    async def test_an_old_reading_cannot_hide_the_first_of_two_commands(self) -> None:
        self.assertEqual(await self.send(1027, [5000]), 0, "manual valve position 50 %")
        await self.look(1)
        reading = await self.slow_look()
        command = await self.meanwhile(self.send(1027, [0]))
        await self.arrive(reading)
        self.assertEqual(await command, 0, "harmless: the feed is still automatic")
        self.assertEqual(await self.send(1026, [1]), modbus.ILLEGAL_VALUE, "this would shut the feed valve")
        self.assertEqual(self.plc.get("feed_mode"), 0)

    async def test_an_old_reading_cannot_undo_a_confirmation(self) -> None:
        engine = self.proxy.engine
        engine.response.enter("level_untrusted", self.proxy.now())
        await self.look(2)
        self.assertEqual(self.plc.get("level_source"), 1)
        engine.clean_s = engine.agreeing_s = 10
        reading = await self.slow_look()
        confirmation = await self.meanwhile(self.proxy.post_confirm(self.order('{"user": "olga"}')))
        await self.arrive(reading)
        self.assertEqual((await confirmation).status_code, 200)
        await self.look(2)
        self.assertEqual(engine.response.state, "normal")
        self.assertEqual((self.plc.get("level_source"), self.plc.get("burner_enable")), (0, 1), "the burner stays on")

    async def test_a_burner_stop_never_waits_for_a_reading(self) -> None:
        reading = await self.slow_look()
        self.assertEqual(await asyncio.wait_for(self.send(*STOP), 5), 0, "the reading is held, and the stop goes through")
        self.assertFalse(reading.done())
        await self.arrive(reading)

    async def test_an_older_start_never_undoes_a_stop(self) -> None:
        """In every mode. Without Faultline, the two would have arrived in the right order."""
        for mode in ("off", "monitor", "protect"):
            self.proxy.engine.mode = mode
            with self.subTest("the start still waits for a reading", mode=mode):
                reading = await self.slow_look()
                start = await self.meanwhile(self.send(*START))
                self.assertEqual(await self.send(*STOP), 0)
                await self.arrive(reading)
                self.assertEqual(await start, modbus.DEVICE_BUSY)
                self.assertEqual(self.plc.get("burner_enable"), 0)
            with self.subTest("they cross on the way to the PLC", mode=mode):
                gate = self.wire.start_gate = Gate()
                start = asyncio.ensure_future(self.send(*START))
                await asyncio.wait_for(gate.reached.wait(), 10)
                self.assertEqual(await self.send(*STOP), 0)
                gate.opened.set()
                self.assertEqual(await start, modbus.DEVICE_BUSY)
                self.wire.start_gate = None
                self.assertEqual(self.plc.get("burner_enable"), 0, "Faultline had to stop it once more")
            late = [e for e in self.records() if e.get("rule") == "S-03" and e["mode"] == mode]
            self.assertEqual([e["action"] for e in late], ["blocked"] * 2)
            self.assertEqual(await self.send(*START), 0, "a new start is fine")

    async def test_a_flood_cannot_delay_a_burner_stop(self) -> None:
        """Thousands of forbidden messages at once. Each of them would like its own sealed record."""
        flood = asyncio.StreamReader()
        flood.feed_data(b"".join(message(bytes((43, 14, 1, 0)), n) for n in range(4000)))
        task = asyncio.ensure_future(self.proxy.client(flood, Phone(LAPTOP)))  # type: ignore[arg-type]
        await asyncio.sleep(0.2)
        started = time.perf_counter()
        self.assertEqual(await self.send(*STOP), 0)
        self.assertLess(time.perf_counter() - started, 0.5, "all the messages together take many seconds")
        await asyncio.sleep(1)
        refused = [e for e in self.records() if e.get("source") == LAPTOP and e["action"] == "blocked"]
        self.assertTrue(5 < len(refused) < 20, len(refused))
        task.cancel()


class Orders(ProxyTest):
    """What the web app asks for. The proxy checks it again, because the web app could be hacked."""

    async def used(self) -> dict[str, Any]:
        """The policy that is in force."""
        return dict(json.loads((await self.proxy.get_policy(None)).body))  # type: ignore[arg-type]

    async def put(self, text: str) -> int:
        body = {"text": text, "number": 2, "user": "emil", "approved_by": "ada"}
        return int((await self.proxy.put_policy(self.order(json.dumps(body)))).status_code)

    async def test_an_override_needs_two_people_and_counts_only_once(self) -> None:
        body = '{"id": "7", "device": "hmi", "writes": {"1024": 1600}, "seconds": 60, "user": "olga", "approved_by": "%s"}'
        for approved_by, status in (("olga", 403), ("emil", 200), ("emil", 409)):
            reply = await self.proxy.post_override(self.order(body % approved_by))
            self.assertEqual(reply.status_code, status)
            self.assertEqual(len(self.proxy.engine.overrides), 1 if status != 403 else 0)

    async def test_a_new_policy_survives_a_restart(self) -> None:
        self.assertEqual(await self.send(1024, [1150]), 0)
        self.assertEqual(await self.put(STRICT.replace("\n", "\r\n")), 200)
        for when in ("at once", "after a restart"):
            with self.subTest(when):
                self.assertEqual(await self.used(), {"number": 2, "text": STRICT, "hash": policy_hash(STRICT)})
                self.assertEqual(await self.send(1024, [1150]), modbus.ILLEGAL_VALUE)
                self.assertEqual(self.rules()[-1], "R-06")
            await self.restart()

    async def test_a_policy_that_cannot_take_effect(self) -> None:
        before = await self.used()
        with self.subTest("it is not safe"):
            self.assertEqual(await self.put(POLICY.replace("from: 1029", "from: 1030")), 422)
        with self.subTest("during an incident"):
            self.proxy.engine.response.enter("level_untrusted", self.proxy.now())
            self.assertEqual(await self.put(STRICT), 409)
            self.proxy.engine.response.clear()
        with self.subTest("the disk is full"), mock.patch.object(Path, "write_text", side_effect=OSError("no space left")):
            self.assertEqual(await self.put(STRICT), 503)
        self.assertEqual(await self.used(), before)
        await self.restart()
        self.assertEqual(await self.used(), before, "nor after a restart")

    async def test_a_saved_policy_that_somebody_changed(self) -> None:
        """Then the original one is used. The web app notices that, and raises an alarm."""
        self.assertEqual(await self.put(STRICT), 200)
        saved = self.data / "policy" / "active.json"
        good = json.loads(saved.read_bytes())
        for bad in ("", "\0" * 500, "[]", json.dumps(good | {"text": "name: x"}), json.dumps({"text": STRICT})):
            with self.subTest(bad[:20]):
                saved.write_text(bad, encoding="utf-8")
                await self.restart()
                self.assertEqual(await self.used(), {"number": 1, "text": POLICY, "hash": policy_hash(POLICY)})

    async def test_there_must_be_something_to_confirm(self) -> None:
        self.assertEqual((await self.proxy.post_confirm(self.order('{"user": "olga"}'))).status_code, 409)

    async def test_orders_that_make_no_sense(self) -> None:
        for body in ("", "{}", '{"mode": "loud", "user": "x"}', '{"mode": "off", "user": ""}',
                     '{"mode": "off", "user": "x", "a": 1}'):
            with self.subTest(body), self.assertRaises(BadOrder) as e:
                await self.proxy.post_mode(self.order(body))
        self.assertEqual((await _bad_order(None, e.exception)).status_code, 422)  # type: ignore[arg-type]
        self.assertEqual(self.proxy.engine.mode, "protect")

    async def test_numbers_for_monitoring(self) -> None:
        await self.send(1024, [1600])
        text = bytes((await self.proxy.metrics(None)).body).decode()  # type: ignore[arg-type]
        numbers = {name: float(value) for name, value in (line.rsplit(" ", 1) for line in text.splitlines())}
        self.assertEqual((numbers["faultline_messages_blocked_total"], numbers["faultline_plc_up"]), (1, 1))
        self.assertEqual(numbers["faultline_evidence_records"], len(self.records()))
        self.assertGreater(numbers['faultline_check_ms{quantile="0.5"}'], 0)


class BrokenParts(ProxyTest):
    async def test_without_a_forecast_nothing_passes(self) -> None:
        def crashes(*_: Any) -> None:
            raise ZeroDivisionError

        enough = threading.Event()
        self.addCleanup(enough.set)

        def hangs(*_: Any) -> None:
            enough.wait(30)

        policy = self.proxy.engine.policy
        real = policy.timing.model_copy(update={"check_ms": 200})
        self.proxy.engine.policy = policy.model_copy(update={"timing": real})
        for predict in (crashes, hangs):
            with self.subTest(predict.__name__):
                self.proxy.predict, started = predict, time.perf_counter()
                self.assertEqual(await self.send(1024, [1050]), modbus.DEVICE_BUSY)
                self.assertLess(time.perf_counter() - started, 5, "it gives up after 200 ms, not after 30 seconds")
                self.assertEqual(self.rules()[-1], "F-01")
                self.assertEqual(await self.send(*STOP), 0, "but a stop needs no forecast")
                self.assertEqual(self.plc.get("pressure_sp"), 10)

    async def test_a_write_that_fails_is_tried_again(self) -> None:
        self.proxy.engine.response.enter("safe_stop", self.proxy.now())
        with mock.patch.object(self.wire, "write", side_effect=modbus.ModbusError(modbus.NO_REPLY)):
            await self.look(2)
        self.assertEqual(self.plc.get("burner_enable"), 1)
        await asyncio.sleep(RETRY_S)
        await self.look(2)
        self.assertEqual(self.plc.get("burner_enable"), 0)

    async def test_the_learned_layer_warns_once_a_minute_and_stops_nothing(self) -> None:
        self.proxy.learner = SimpleNamespace(add=lambda _: None, check=lambda: True)  # type: ignore[assignment]
        for _ in range(3):
            await self.proxy.housekeeping()
        found = [e for e in self.records() if e.get("rule") == "M-01"]
        self.assertEqual([(e["severity"], e["action"]) for e in found], [("warning", "warned")])
        self.assertEqual(await self.send(1024, [1050]), 0)

    async def test_without_the_learned_layer_the_rest_works(self) -> None:
        for problem in (ImportError("scikit-learn is not installed"), ValueError("the file is damaged")):
            with self.subTest(problem), mock.patch("faultline.proxy.server.load_normal", side_effect=problem):
                await self.open_the_doors()
                self.assertIsNone(self.proxy.learner)
                await self.look(1)
                await self.proxy.housekeeping()
                self.assertEqual(await self.send(1024, [1600]), modbus.ILLEGAL_VALUE)


class BrokenDisk(ProxyTest):
    async def test_a_new_mode_that_cannot_be_saved(self) -> None:
        with mock.patch.object(Path, "write_text", side_effect=OSError("no space left")):
            reply = await self.proxy.post_mode(self.order('{"mode": "off", "user": "ada", "may_lower": true}'))
        self.assertEqual((reply.status_code, self.proxy.engine.mode), (200, "off"))
        self.assertIn(b"after a restart the old mode is back", reply.body)
        await self.restart()
        self.assertEqual(self.proxy.engine.mode, "protect")

    async def test_the_boiler_stays_safe_and_no_record_is_lost(self) -> None:
        with mock.patch.object(os, "fsync", side_effect=OSError("no space left")):
            self.assertEqual(await self.send(1024, [1600]), modbus.ILLEGAL_VALUE, "still blocked")
            self.assertEqual(await self.send(*STOP), 0, "and a stop still works")
            await self.look(3)
            await self.proxy.housekeeping()
            state = (await self.proxy.live(SimpleNamespace(query_params={}))).body  # type: ignore[arg-type]
            self.assertIn(b'"unwritten":1', state, "the web app can show it")
        await self.proxy.housekeeping()
        titles = [e["title"] for e in self.records()]
        self.assertEqual(titles[-2:], ["Dangerous command", "Evidence was written late"])
        self.assertTrue(verify(self.data / "evidence" / "proxy", "proxy", public_key(self.data, "proxy")).ok)

    async def test_a_locked_file_does_not_stop_the_proxy(self) -> None:
        """Windows does not let us replace a file while a backup or a virus scanner reads it."""
        await self.proxy.housekeeping()
        with (self.data / "policy" / "devices.json").open("rb"):
            await self.proxy.housekeeping()
            self.assertEqual(self.proxy._save("devices.json", "{}"), os.name != "nt")
        self.assertTrue(self.proxy._save("devices.json", "{}"))

    async def test_an_almost_full_disk_is_kept_for_the_evidence(self) -> None:
        """A capture can be large. The sealed records are small, and they matter more."""
        with mock.patch.object(shutil, "disk_usage", return_value=SimpleNamespace(free=1000)):
            await self.send(1024, [1600])
            await self.proxy.housekeeping()
        self.assertIsNone(self.proxy.recorder.open)
        self.assertEqual(list((self.data / "evidence" / "captures").iterdir()), [])
        self.assertEqual(self.rules(), ["C-01"])


class PacketCaptures(ProxyTest):
    async def test_one_that_was_still_open_is_sealed(self) -> None:
        for how in ("a normal stop", "a power cut"):
            with self.subTest(how):
                await self.send(1024, [1600])
                await self.proxy.housekeeping()
                self.assertEqual(len(list((self.data / "evidence" / "captures").glob("*.part"))), 1)
                if how == "a normal stop":
                    self.proxy.finish()
                self.proxy = self.start()
                await self.open_the_doors()
                await self.look(10)
                result = check_all(self.data)
                self.assertTrue(result["ok"], result)
        self.assertEqual([c["state"] for c in result["captures"]], ["intact"] * 2)

    async def test_a_damaged_one_does_not_stop_the_start(self) -> None:
        folder = self.data / "evidence" / "captures"
        folder.mkdir(parents=True)
        (folder / "capture-000009.pcap.part").write_bytes(b"this is not a capture")
        await self.open_the_doors()
        self.assertEqual([p.name for p in folder.iterdir()], ["capture-000009.pcap.part"], "it stays as it was found")

    async def test_a_change_while_it_is_being_written(self) -> None:
        """The hash is taken from the bytes on their way to the disk, so it does not cover the change."""
        await self.send(1024, [1600])
        await self.proxy.housekeeping()
        part = next((self.data / "evidence" / "captures").glob("*.part"))
        content = bytearray(part.read_bytes())
        content[60] ^= 1
        part.write_bytes(content)
        self.proxy.finish()
        self.assertEqual([c["state"] for c in check_all(self.data)["captures"]], ["changed"])


if __name__ == "__main__":
    unittest.main()

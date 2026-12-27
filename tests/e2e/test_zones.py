"""Who can reach what, tried on real sockets."""

import json
import socket
import time
import unittest
from typing import ClassVar

import httpx
from websockets.exceptions import InvalidStatus

from common import modbus
from common.registers import plc_registers
from tests.stack import Stack


class Zones(unittest.IsolatedAsyncioTestCase):
    stack: ClassVar[Stack]

    @classmethod
    def setUpClass(cls) -> None:
        cls.stack = Stack(8)
        cls.stack.__enter__()
        cls.addClassCleanup(cls.stack.__exit__)
        time.sleep(1.5)

    async def answers(self, source: str, zone: str, target: str) -> bool:
        """Can `source` read a register from `target`?"""
        client = self.stack.modbus(source, zone, target)
        client.timeout = 1.0
        try:
            await client.read(0, 1)
        except modbus.ModbusError as e:
            return e.code != modbus.NO_REPLY
        else:
            return True
        finally:
            await client.close()

    async def test_the_plc_answers_only_faultline(self) -> None:
        self.assertTrue(await self.answers("faultline", "control", "plc"))
        for source, zone in (("hmi", "ops"), ("attack_lab", "ops"), ("gateway", "field"), ("api", "mgmt")):
            for target_zone in ("control", "field"):
                client = modbus.Client(self.stack.site.address("plc", target_zone), self.stack.site.modbus_port,
                                       self.stack.site.address(source, zone), 1.0)
                with self.subTest(source=source, target=target_zone), self.assertRaises(modbus.ModbusError) as e:
                    await client.read(0, 1)
                self.assertEqual(e.exception.code, modbus.NO_REPLY)

    async def test_the_operator_network_reaches_faultline(self) -> None:
        self.assertTrue(await self.answers("hmi", "ops", "faultline"))
        self.assertTrue(await self.answers("attack_lab", "ops", "faultline"))

    async def test_one_device_cannot_use_up_all_connections(self) -> None:
        guests = [self.stack.modbus("attack_lab", "ops", "faultline") for _ in range(8)]
        answered = 0
        try:
            for guest in guests:
                guest.timeout = 1.0
                try:
                    await guest.read(0, 1)
                    answered += 1
                except modbus.ModbusError as e:
                    self.assertEqual(e.code, modbus.NO_REPLY)
            self.assertEqual(answered, 5, "the policy allows five connections per device")
            self.assertTrue(await self.answers("hmi", "ops", "faultline"), "the operator screen still gets in")
        finally:
            for guest in guests:
                await guest.close()

    async def test_faultline_cannot_read_the_real_boiler(self) -> None:
        site = self.stack.site
        for zone in ("control", "ops", "mgmt"):
            client = modbus.Client(site.address("plant", "field"), site.modbus_port, site.address("faultline", zone), 1.0)
            with self.assertRaises(modbus.ModbusError):
                await client.read(0, 4, modbus.READ_INPUT)

    async def test_the_truth_needs_a_login(self) -> None:
        good = self.stack.pass_cookie()[0]
        with self.stack.socket("truth", "/truth", f"faultline_pass={good}") as s:
            self.assertIn("level", json.loads(s.recv(timeout=3)))
        old = self.stack.pass_cookie(now=time.time() - 3600)[0]
        for name, cookie, origin in (("no pass", "", None), ("forged", f"faultline_pass={good[:-6]}AAAAAA", None),
                                     ("expired", f"faultline_pass={old}", None),
                                     ("another website", f"faultline_pass={good}", "http://evil.example")):
            for service, path in (("truth", "/truth"), ("hmi", "/hmi/live")):
                with self.subTest(name, service=service), self.assertRaises(InvalidStatus):
                    self.stack.socket(service, path, cookie, origin)

    async def test_control_ports_need_address_and_token(self) -> None:
        site = self.stack.site
        ports = (("faultline", "mgmt", "control", "/live"), ("attack_lab", "attack", "control", "/range"),
                 ("gateway", "attack", "tamper", "/tamper"), ("hmi", "attack", "implant", "/implant"),
                 ("plant", "attack", "sim", "/reset"))
        for host, zone, service, path in ports:
            url = f"http://{site.address(host, zone)}:{site.port(service)}{path}"
            for source, token in (("127.0.0.1", self.stack.token), (site.address("api", "attack"), "wrong"),
                                  (site.address("hmi", "ops"), self.stack.token)):
                transport = httpx.AsyncHTTPTransport(local_address=source)
                with self.subTest(url, source=source):
                    async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
                        reply = await client.post(url, headers={"authorization": f"Bearer {token}"}, json={})
                    self.assertIn(reply.status_code, (401, 403), reply.text)

    async def test_the_simulation_takes_only_what_it_knows(self) -> None:
        for source, target in (("plc", "gateway"), ("gateway", "plant")):
            client = self.stack.modbus(source, "field", target)
            for pdu in (modbus.read_request(50, 1, modbus.READ_INPUT), modbus.read_request(0, 1), modbus.write_request(7, [1])):
                with self.subTest(target, pdu=pdu.hex()), self.assertRaises(modbus.ModbusError) as e:
                    await client.request(pdu)
                self.assertEqual(e.exception.code, modbus.ILLEGAL_ADDRESS)
            await client.close()
        gateway, lab = self.stack.gateway(), self.stack.lab()
        self.assertEqual(gateway.post("/tamper", json={"mode": "explode"}).status_code, 400)
        self.assertEqual(lab.post("/range/start/A9").status_code, 404)
        self.assertEqual([lab.post(f"/range/start/{name}").status_code for name in ("A1", "A3")], [200, 409], "one at a time")
        self.assertEqual(lab.post("/range/stop").json()["running"], None)
        self.assertEqual(gateway.get("/tamper").json(), {"mode": "normal", "rate": 0})

    async def test_nothing_listens_on_the_real_network(self) -> None:
        """Other computers must not reach a single port."""
        site = self.stack.site
        ports = {site.modbus_port, *(site.browser_port(p) for p in ("web", "hmi", "truth")),
                 *(site.port(p) for p in ("control", "tamper", "implant", "sim"))}
        own = {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
        for address in own - {"127.0.0.1"}:
            for port in ports:
                with socket.socket() as s:
                    s.settimeout(0.3)
                    self.assertNotEqual(s.connect_ex((address, port)), 0, f"port {port} is reachable from outside")

    async def test_the_operator_role_is_checked_by_the_screen_itself(self) -> None:
        origin, port = self.stack.origin, self.stack.site.browser_port("hmi")
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
            async def send(roles: tuple[str, ...], where: str = origin, csrf: str | None = None, age: float = 0) -> int:
                cookie, token = self.stack.pass_cookie(roles=roles, now=time.time() - age)
                reply = await client.post("/hmi/burner/stop", headers={
                    "cookie": f"faultline_pass={cookie}", "origin": where, "x-csrf-token": csrf or token})
                return reply.status_code

            for role in ("analyst", "engineer", "admin"):
                self.assertEqual(await send((role,)), 403, role)
            self.assertEqual(await send(("operator",), where="http://evil.example"), 403)
            self.assertEqual(await send(("operator",), csrf="wrong"), 403)
            self.assertEqual(await send(("operator",), age=48 * 3600), 401)
            self.assertEqual(await send(("operator",), age=1800), 200, "an expired pass is good enough to stop the burner")
            plc = self.stack.modbus("faultline", "control", "plc")
            self.assertEqual(await plc.read(plc_registers()["burner_enable"].address, 1), (0,))
            await plc.close()


if __name__ == "__main__":
    unittest.main()

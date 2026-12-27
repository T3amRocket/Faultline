"""The API: who may do what, login and accounts."""

import asyncio
import base64
import inspect
import os
import re
import time
import unittest
from unittest import mock

import httpx

from api import security
from api.people import person_for
from common import passes
from common.keys import public_key
from common.site import ROOT
from tests.api_case import OPEN_TO_ALL, POLICY, ROLES, ROUTES, ApiTest, Tab


class WhoMayDoWhat(ApiTest):
    def test_every_route_runs_on_the_main_thread(self) -> None:
        """Ordinary functions would run in other threads, and the database has only one."""
        for route in ROUTES:
            self.assertTrue(inspect.iscoroutinefunction(route.endpoint), route.path)
            for part in route.dependant.dependencies:
                self.assertTrue(inspect.iscoroutinefunction(part.call), route.path)

    async def test_nothing_works_without_a_login(self) -> None:
        stranger = self.browser()
        for route in ROUTES:
            for method in route.methods:
                if (method, route.path) in OPEN_TO_ALL:
                    continue
                path = re.sub(r"\{.*?\}", "1", route.path)
                reply = await stranger.request(method, "/api/v1" + path, json={})
                self.assertIn(reply.status_code, (401, 422), f"{method} {route.path}")
                self.assertNotIn("ok", reply.json(), route.path)

    async def test_the_full_matrix(self) -> None:
        """Every route that names a right, tried by every role."""
        words = {"attack": "A1", "decision": "reject", "channel": "webhook", "address": "127.0.0.1", "file": "x.pcap"}
        checked = 0
        for route in ROUTES:
            rights = [part.call.right for part in route.dependant.dependencies if part.call and hasattr(part.call, "right")]
            if not rights:
                continue
            path = re.sub(r"\{(.*?)\}", lambda m: words.get(m.group(1), "999"), route.path)
            for role in ROLES:
                for method in route.methods:
                    reply = await self.ask(role, method, path, None if method == "GET" else {})
                    allowed = role in security.RIGHTS[rights[0]]
                    self.assertEqual(reply.status_code == 403, not allowed, f"{role} {method} {path}: {reply.text}")
                    checked += 1
        self.assertGreater(checked, 80)

    async def test_the_table_from_the_plan(self) -> None:
        """The roles as written in the project description."""
        expected = {
            "operator": {"plant.command", "plant.confirm", "override.ask", "incident.ack"},
            "analyst": {"incident.ack", "incident.triage", "evidence.export", "audit.read"},
            "engineer": {"override.approve", "policy.propose", "mode.change", "range.use"},
            "admin": {"policy.approve", "mode.change", "mode.lower", "range.use", "assets.edit", "users.manage",
                      "settings.manage", "audit.read"}}
        for role in ROLES:
            self.assertEqual(set((await self.ask(role, "GET", "/me")).json()["rights"]), expected[role])

    async def test_every_refusal_is_recorded(self) -> None:
        both = (await self.ask("admin", "POST", "/users", {"username": "zoe", "name": "Zoe", "roles": ["engineer", "admin"]}
                               )).json()
        self.app.db.run("UPDATE users SET must_change = 0")
        self.people["zoe"] = await self.enter("zoe", both["password"])
        await self.ask("zoe", "POST", "/policy", {"text": POLICY + "\n# x", "comment": "My own idea"})
        self.alert()
        operator = await self.as_("operator")
        refused = {
            "a missing role": self.ask("operator", "POST", "/mode", {"mode": "off", "reason": "let me in"}),
            "a note": self.ask("operator", "POST", "/incidents/1/messages", {"text": "/note hello"}),
            "one's own proposal": self.ask("zoe", "POST", "/policy/2/approve", {"compared_with": 1}),
            "a wrong password": self.ask("operator", "POST", "/me/password", {"old": "wrong", "new": "x"}),
            "another website": operator.post("/api/v1/logout", headers={"origin": "http://evil.example"})}
        for name, request in refused.items():
            before = len(self.audit())
            self.assertEqual((await request).status_code, 403, name)
            new = self.audit()[before:]
            self.assertEqual([(title, user) for title, user, _ in new],
                             [("Not allowed", "zoe" if name.startswith("one") else "operator")], name)
        self.assertEqual(self.app.proxy.calls[1:], [], "nothing of this reached the proxy")  # type: ignore[attr-defined]

    async def test_refusals_cannot_flood_the_audit_log(self) -> None:
        before = len(self.audit())
        for _ in range(50):
            await self.ask("engineer", "GET", "/users")
        self.assertEqual(len(self.audit()) - before, 2, "one login and one refusal")
        self.app.journal.close()
        self.assertIn("49 more times", self.audit()[-1][2])

    async def test_only_an_admin_may_lower_the_protection(self) -> None:
        """The proxy decides, because only it knows the mode for certain. See test_proxy.py."""
        for role, may in (("engineer", False), ("admin", True)):
            await self.ask(role, "POST", "/mode", {"mode": "off", "reason": "Testing"})
            order = self.app.proxy.calls[-1][2]  # type: ignore[attr-defined]
            self.assertEqual(order, {"mode": "off", "user": role, "may_lower": may})


class Login(ApiTest):
    async def try_(self, username: str, password: str, code: str = "", **headers: str) -> httpx.Response:
        return await self.browser(**headers).post("/api/v1/login", json={"username": username, "password": password,
                                                                         "code": code})

    async def test_wrong_name_and_wrong_password_look_the_same(self) -> None:
        a, b = await self.try_("operator", "wrong"), await self.try_("nobody", "wrong")
        self.assertEqual((a.status_code, a.json()), (b.status_code, b.json()))
        self.assertEqual(a.status_code, 401)

    async def test_guessing_gets_slower(self) -> None:
        codes = [(await self.try_("operator", "wrong")).status_code for _ in range(6)]
        self.assertEqual(codes, [401] * 5 + [429])
        self.assertEqual((await self.try_("operator", self.passwords["operator"])).status_code, 429)
        self.assertEqual((await self.try_("analyst", self.passwords["analyst"])).status_code, 200, "others are not affected")
        rows = self.app.db.all("SELECT title, severity FROM incidents")
        self.assertEqual(rows, [{"title": "Repeated failed logins", "severity": "warning"}])

    async def test_many_guesses_at_once_gain_nothing(self) -> None:
        guesses = [f"guess number {n}" for n in range(19)] + [self.passwords["operator"]]
        replies = await asyncio.gather(*(self.try_("operator", g) for g in guesses))
        self.assertEqual(sorted(r.status_code for r in replies), [401] * 5 + [429] * 15)

    async def test_a_password_in_the_name_field_is_not_kept(self) -> None:
        for _ in range(5):
            await self.try_("My-Secret-Passw0rd", "x")
        self.assertIn("Repeated failed logins", [title for title, _, _ in self.audit()])
        self.app.db.run("PRAGMA wal_checkpoint(TRUNCATE)")
        for path in self.data.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"my-secret-passw0rd", path.read_bytes().lower(), path.name)

    async def test_other_pages_on_this_computer_are_turned_away(self) -> None:
        """Cookies do not know ports. So a page on 127.0.0.1:3000 could ask for downloads in our name."""
        client = await self.as_("operator")
        for where, expected in {"same-origin": 200, "none": 200, "same-site": 403, "cross-site": 403}.items():
            reply = await client.get("/api/v1/me", headers={"sec-fetch-site": where})
            self.assertEqual(reply.status_code, expected, where)

    async def test_other_websites_are_turned_away(self) -> None:
        self.assertEqual((await self.try_("operator", self.passwords["operator"], origin="http://evil.example")).status_code, 403)
        client = await self.as_("operator")
        for change in ({"origin": "http://evil.example"}, {"origin": ""}, {"x-csrf-token": "guess"}, {"x-csrf-token": ""}):
            reply = await client.post("/api/v1/logout", headers=change)
            self.assertEqual(reply.status_code, 403, change)
        self.assertEqual((await client.get("/api/v1/me", headers={"host": "evil.example"})).status_code, 403)
        self.assertEqual((await client.get("/api/v1/me")).status_code, 200)

    async def test_logout_ends_the_session(self) -> None:
        client = await self.as_("operator")
        token = client.cookies["faultline_session"]
        signed = passes.check(public_key(self.data, "pass"), client.cookies["faultline_pass"])
        assert signed
        ended = passes.Ended(self.data)  # the operator screen has a list like this one
        self.assertNotIn(signed, ended)
        self.assertEqual((await client.post("/api/v1/logout")).status_code, 200)
        self.assertIsNone(person_for(self.app.db, token))
        self.assertIn(signed, ended)

    async def test_cookies_are_out_of_reach_for_scripts(self) -> None:
        reply = await self.try_("operator", self.passwords["operator"])
        for cookie in reply.headers.get_list("set-cookie"):
            self.assertIn("HttpOnly", cookie)
            self.assertIn("samesite=strict", cookie.lower())

    async def test_two_factor(self) -> None:
        client = await self.as_("admin")
        reply = await client.post("/api/v1/me/two-factor/enable", json={"code": "123456"})
        self.assertEqual(reply.status_code, 409, "there is no secret yet")
        start = (await client.post("/api/v1/me/two-factor/start")).json()
        secret = base64.b32decode(start["secret"])
        now = time.time()
        code = security._totp(secret).generate(now).decode()
        self.assertEqual((await client.post("/api/v1/me/two-factor/enable", json={"code": "000000"})).status_code, 422)
        self.assertEqual((await client.post("/api/v1/me/two-factor/enable", json={"code": code})).status_code, 200)
        password = self.passwords["admin"]
        self.assertEqual((await self.try_("admin", password)).json(), {"need_code": True})
        self.assertEqual(self.audit()[-1][0], "Waiting for the code", "perhaps someone else knows the password")
        self.assertEqual((await self.try_("admin", password, code)).status_code, 401, "this code was already used")
        following = security._totp(secret).generate(now + 30).decode()
        self.assertEqual((await self.try_("admin", password, following)).status_code, 200)
        self.assertEqual((await self.try_("admin", password, following)).status_code, 401)
        self.assertEqual((await client.post("/api/v1/me/two-factor/start")).status_code, 409, "it would replace the secret")
        self.assertEqual((await client.post("/api/v1/me/two-factor/disable", json={"password": "x"})).status_code, 403)
        self.assertEqual((await client.post("/api/v1/me/two-factor/disable", json={"password": password})).status_code, 200)
        self.assertEqual((await self.try_("admin", password)).json()["user"]["two_factor"], False)

    async def test_a_new_password(self) -> None:
        one, two = await self.as_("analyst"), await self.enter("analyst", self.passwords["analyst"])
        old, new = self.passwords["analyst"], "a much longer sentence"
        for wrong in ({"old": "nope", "new": new}, {"old": old, "new": "short"}, {"old": old, "new": "analyst analyst"},
                      {"old": old, "new": "abababababab"}, {"old": old, "new": "long " * 50}, {"old": old, "new": old}):
            self.assertIn((await one.post("/api/v1/me/password", json=wrong)).status_code, (403, 422), wrong)
        self.assertEqual((await one.post("/api/v1/me/password", json={"old": old, "new": new})).status_code, 200)
        self.assertEqual((await one.get("/api/v1/me")).status_code, 200)
        self.assertEqual((await two.get("/api/v1/me")).status_code, 401, "other sessions end")
        self.assertEqual((await self.try_("analyst", old)).status_code, 401)

    async def test_a_reset_by_an_admin_wins(self) -> None:
        """A thief who knows the password changes it at the very moment when an admin resets the account."""
        thief, old = await self.as_("analyst"), self.passwords["analyst"]
        number = (await thief.get("/api/v1/me")).json()["user"]["id"]
        hash_it, first = self.app.hash, []

        async def in_between(password: str) -> str:
            self.app.hash = hash_it  # type: ignore[method-assign]
            first.append((await self.ask("admin", "POST", f"/users/{number}/reset")).json()["password"])
            return await hash_it(password)

        self.app.hash = in_between  # type: ignore[method-assign]
        reply = await thief.post("/api/v1/me/password", json={"old": old, "new": "the thief chose this"})
        self.assertEqual(reply.status_code, 409)
        self.assertEqual((await self.try_("analyst", "the thief chose this")).status_code, 401)
        self.assertTrue((await self.try_("analyst", first[0])).json()["user"]["must_change"])

    async def test_the_database_holds_no_secret_in_plain_text(self) -> None:
        client = await self.as_("admin")
        secret = (await client.post("/api/v1/me/two-factor/start")).json()["secret"]
        await client.put("/api/v1/settings", json={"webhook_secret": "very-secret-value", "webhook_url": "https://x.test/Tok3n"})
        self.app.db.run("PRAGMA wal_checkpoint(TRUNCATE)")
        raw = (self.data / "faultline.db").read_bytes()
        for text in (*self.passwords.values(), secret, "very-secret-value", "Tok3n", client.cookies["faultline_session"]):
            self.assertNotIn(text.encode(), raw)


class WebFiles(ApiTest):
    async def test_every_file_of_the_web_app_is_served(self) -> None:
        files = [f for f in (ROOT / "web").rglob("*") if f.is_file()]
        self.assertGreater(len(files), 20)
        for file in files:
            reply = await self.browser().get("/" + file.relative_to(ROOT / "web").as_posix())
            self.assertEqual((reply.status_code, reply.content), (200, file.read_bytes()), file.name)

    async def test_a_link_cannot_make_windows_open_another_place(self) -> None:
        """A path like \\\\server\\share would make Windows contact that server with this user's login."""
        opened: list[str] = []

        def look_up(path: str, **_: bool) -> str:
            opened.append(os.path.abspath(path))
            return opened[-1]

        for path in ("/%5C%5Cserver%5Cshare%5Cx", "/js/%5C%5Cserver%5Cshare%5Cx", "//server/share/x",
                     "/C:%5CWindows%5Cwin.ini", "/C:/Windows/win.ini", "/..%5C..%5CREADME.md", "/%2e%2e/%2e%2e/README.md",
                     "/js/main.js::$DATA", "/js/main.js%00"):
            with mock.patch("starlette.staticfiles.os.path.realpath", look_up):
                reply = await self.browser().get(path)
            self.assertEqual(reply.status_code, 404, path)
            for place in opened:
                self.assertTrue(place.startswith(str(ROOT)), f"{path} opened {place}")


class Accounts(ApiTest):
    async def test_a_new_person_must_choose_a_password(self) -> None:
        reply = await self.ask("admin", "POST", "/users", {"username": "mia", "name": "Mia", "roles": ["analyst"]})
        client = await self.enter("mia", reply.json()["password"])
        self.assertNotIn("faultline_pass", client.cookies)
        self.assertEqual((await client.get("/api/v1/incidents")).status_code, 403)
        tab = Tab(self.web, "/api/v1/live", dict(client.cookies), self.origin)
        self.assertEqual(await tab.messages(), ["websocket.close"])
        await client.post("/api/v1/me/password", json={"old": reply.json()["password"], "new": "blue horses run far"})
        self.assertEqual((await client.get("/api/v1/incidents")).status_code, 200)

    async def test_switching_someone_off_ends_the_session(self) -> None:
        operator = await self.as_("operator")
        signed = passes.check(public_key(self.data, "pass"), operator.cookies["faultline_pass"])
        number = (await operator.get("/api/v1/me")).json()["user"]["id"]
        await self.ask("admin", "PATCH", f"/users/{number}", {"name": "Olga"})
        self.assertEqual((await operator.get("/api/v1/me")).status_code, 200, "a new name ends nothing")
        self.assertIn("name 'Olga'", self.audit()[-1][2])
        await self.ask("admin", "PATCH", f"/users/{number}", {"active": False})
        self.assertEqual((await operator.get("/api/v1/me")).status_code, 401)
        self.assertIn(signed, passes.Ended(self.data), "the operator screen refuses the pass too")

    async def test_a_reset_on_the_command_line_ends_the_session(self) -> None:
        operator = await self.as_("operator")
        signed = passes.check(public_key(self.data, "pass"), operator.cookies["faultline_pass"])
        self.assertEqual((await self.command_line("user", "operator"))[0], 0)
        self.assertEqual((await operator.get("/api/v1/me")).status_code, 401)
        self.assertIn(signed, passes.Ended(self.data))
        self.assertEqual(self.audit()[-1], ("Account reset", "", "operator, on the command line."))

    async def test_the_last_admin_stays(self) -> None:
        number = (await self.ask("admin", "GET", "/me")).json()["user"]["id"]
        for change in ({"active": False}, {"roles": ["analyst"]}):
            self.assertEqual((await self.ask("admin", "PATCH", f"/users/{number}", change)).status_code, 409)
        self.assertEqual((await self.ask("admin", "GET", "/me")).status_code, 200)

    async def test_bad_input(self) -> None:
        for body in ({"username": "a b", "name": "x", "roles": ["admin"]}, {"username": "ab", "name": "x", "roles": ["root"]},
                     {"username": "ab", "name": "x", "roles": []}, {"username": "ab", "name": "x", "roles": ["admin"], "x": 1}):
            self.assertEqual((await self.ask("admin", "POST", "/users", body)).status_code, 422, body)
        self.assertEqual((await self.ask("admin", "POST", "/users", {"username": "ADMIN", "name": "x", "roles": ["admin"]})
                          ).status_code, 409, "names differ by more than capital letters")


if __name__ == "__main__":
    unittest.main()

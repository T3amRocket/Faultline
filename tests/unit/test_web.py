"""Checks on the web app that need no browser.

Node is not needed to run Faultline, so there is no JavaScript test runner either.
These checks catch the mistakes that a build tool would catch: a missing file, a
misspelled name, or a request to a path that the server does not have.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from api.app import describe

WEB = Path(__file__).resolve().parents[2] / "web"
SCRIPTS = {f.relative_to(WEB / "js").as_posix(): f.read_text(encoding="utf-8") for f in (WEB / "js").rglob("*.js")}


def exported(text: str) -> set[str]:
    names = set(re.findall(r"^export (?:default )?(?:async )?(?:function|const|let|class) (\w+)", text, re.M))
    for line in re.findall(r"^export const (.+);$", text, re.M):
        names |= set(re.findall(r"(\w+) = ", line))
    return names


class WebApp(unittest.TestCase):
    def test_every_import_exists_and_is_used(self) -> None:
        for name, text in SCRIPTS.items():
            rest = re.sub(r"^import .+?;$", "", text, flags=re.M | re.S)
            for names, source in re.findall(r'^import \{(.+?)\} from "(.+?)";', text, re.M | re.S):
                target = (WEB / "js" / name).parent.joinpath(source).resolve()
                self.assertTrue(target.exists(), f"{name} imports {source}")
                known = exported(target.read_text(encoding="utf-8"))
                for wanted in (n.strip() for n in names.split(",") if n.strip()):
                    with self.subTest(file=name, name=wanted):
                        self.assertIn(wanted, known)
                        self.assertTrue(re.search(rf"\b{wanted}\b", rest), "imported, but not used")

    def test_every_request_has_a_route(self) -> None:
        routes = {(method.upper(), re.sub(r"\{\w+\}", "*", path.removeprefix("/api/v1")))
                  for path, methods in describe()["paths"].items() for method in methods}
        found = 0
        for name, text in SCRIPTS.items():
            for verb, path in re.findall(r"""\b(get|post|put|patch|download)\([`"](/[^`"?]*)[`"]""", text):
                method, path = {"download": "GET"}.get(verb, verb.upper()), re.sub(r"\$\{[^}]*\}+", "*", path)
                found += 1
                with self.subTest(file=name, request=f"{method} {path}"):
                    self.assertTrue(any(m == method and matches(path, route) for m, route in routes))
        self.assertGreater(found, 40)

    def test_the_written_description_of_the_api_is_up_to_date(self) -> None:
        written = json.loads((WEB.parent / "contracts" / "openapi.json").read_text(encoding="utf-8"))
        self.assertTrue(written == describe(), "Write it again: python -m api.app")

    def test_text_from_the_network_never_becomes_html(self) -> None:
        for name, text in SCRIPTS.items():
            for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
                self.assertNotIn(risky, text, name)

    def test_the_page_works_under_our_strict_security_policy(self) -> None:
        page = (WEB / "index.html").read_text(encoding="utf-8")
        self.assertNotRegex(page, r"<script(?![^>]*\bsrc=)")
        self.assertNotRegex(page, r"\s(style|on\w+)=")
        self.assertNotRegex(page, r"https?://")

    def test_every_screen_and_icon_exists(self) -> None:
        for screen in re.findall(r'\{ id: "(\w+)", name:', SCRIPTS["shell.js"]):
            self.assertTrue(f"screens/{screen}.js" in SCRIPTS, screen)
        drawn = set(re.findall(r'(\w+): "M', SCRIPTS["icons.js"]))
        for name, text in SCRIPTS.items():
            for wanted in re.findall(r"""\bicon(?:\(|: )"(\w+)\"""", text):
                self.assertTrue(wanted in drawn, f"{name}: {wanted}")


def matches(path: str, route: str) -> bool:
    """A star on either side stands for any one part: /policy/*/* fits /policy/*/approve."""
    a, b = path.split("/"), route.split("/")
    return len(a) == len(b) and all(x == y or "*" in (x, y) for x, y in zip(a, b, strict=True))


if __name__ == "__main__":
    unittest.main()

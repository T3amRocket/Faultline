"""The gate in front of every route: who is asking, and are they allowed?"""

from __future__ import annotations

import hmac
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict
from starlette.requests import HTTPConnection

from api.backend import Backend
from api.people import Person, person_for
from api.security import RIGHTS

SESSION_COOKIE = "faultline_session"
SAFE = ("GET", "HEAD", "OPTIONS")


class Strict(BaseModel):
    """Unknown fields are refused, so a typing mistake is never silently ignored."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


async def backend_of(connection: HTTPConnection) -> Backend:
    backend: Backend = connection.app.state.backend
    return backend


App = Annotated[Backend, Depends(backend_of)]


def from_our_page(connection: HTTPConnection, app: Backend) -> bool:
    """Browsers always say which page sent a request. Other websites are turned away."""
    return connection.headers.get("origin") in app.site.web_origins


async def signed_in(request: Request, app: App) -> Person:
    """The person behind the session cookie."""
    person = person_for(app.db, request.cookies.get(SESSION_COOKIE))
    if person is None:
        raise HTTPException(401, "Please log in.")
    request.state.person = person  # so that a refusal can be written down with a name
    # Browsers send our cookies to every port of 127.0.0.1. This header, which no page can fake,
    # says whether another local page is asking. "none" means that the address was typed in.
    ours = request.headers.get("sec-fetch-site", "none") in ("same-origin", "none")
    if request.method not in SAFE:
        # CSRF: another website can make the browser send our cookie, but it can
        # neither fake the Origin header nor read the token.
        token = request.headers.get("x-csrf-token", "")
        ours = ours and from_our_page(request, app) and hmac.compare_digest(token.encode(), person.csrf.encode())
    if not ours:
        raise HTTPException(403, "This request did not come from the Faultline page.")
    return person


async def ready(person: Annotated[Person, Depends(signed_in)]) -> Person:
    if person.must_change:
        raise HTTPException(403, "Choose a new password first.")
    return person


Me = Annotated[Person, Depends(ready)]


def need(right: str) -> Any:
    """Use as `me: Person = need("policy.propose")`."""
    assert right in RIGHTS, right

    async def check(person: Me) -> Person:
        if not person.may(right):
            raise HTTPException(403, f"This needs one of these roles: {', '.join(sorted(RIGHTS[right]))}.")
        return person

    check.right = right  # type: ignore[attr-defined]  # tests list every route with its right
    return Depends(check)

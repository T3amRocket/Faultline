"""Login, logout, password and two-factor."""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field

from api.access import SESSION_COOKIE, App, Me, Strict, from_our_page, signed_in
from api.backend import Backend
from api.db import Row
from api.people import SESSION_MS, Person, login_failed, person_for, start_session, wait_before_login
from api.security import (
    check_code,
    hash_token,
    new_totp_secret,
    password_matches,
    qr_path,
    rights_of,
    totp_uri,
    weak,
)
from common import passes
from faultline import __version__

router = APIRouter()
AnyPerson = Annotated[Person, Depends(signed_in)]  # also people who must change their password first


class Login(Strict):
    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=200)
    code: str = Field("", max_length=10)


class NewPassword(Strict):
    old: str = Field(max_length=200)
    new: str = Field(max_length=200)


class Code(Strict):
    code: str = Field(min_length=6, max_length=6)


class Password(Strict):
    password: str = Field(max_length=200)


def _cookie(app: Backend, response: Response, name: str, value: str) -> None:
    # Not marked "Secure", because this runs on http://127.0.0.1. Traffic to this
    # address never leaves the computer.
    response.set_cookie(name, value, max_age=SESSION_MS // 1000, httponly=True, samesite="strict", path="/")


def _give_pass(app: Backend, response: Response, person: Person) -> None:
    """Hand out the short signed pass for the operator screen and the truth feed."""
    if not person.must_change:
        _cookie(app, response, passes.COOKIE, passes.issue(app.pass_key, person.username, person.name,
                                                           list(person.roles), person.csrf))


def _describe(app: Backend, person: Person) -> dict[str, Any]:
    return {"user": {"id": person.id, "username": person.username, "name": person.name, "roles": person.roles,
                     "two_factor": person.two_factor, "must_change": person.must_change},
            "rights": rights_of(person.roles), "csrf": person.csrf, "version": __version__,
            "ports": {"hmi": app.site.browser_port("hmi"), "truth": app.site.browser_port("truth")}}


def _mistake(app: Backend, username: str, known: bool) -> int:
    """Count a wrong password or code. Returns how many there were in a row."""
    count = login_failed(app.db, app.vault.tag(username))
    if count == 5:
        # Never repeat an unknown name. Sometimes it is a password that was typed into the wrong field.
        name = repr(username) if known else "an account that does not exist"
        app.record(None, "Repeated failed logins", f"Someone tried to log in as {name} five times without success. "
                   "New tries now have to wait.", kind="login", severity="warning", type="alert", layer="system")
    return count


async def checked(app: Backend, username: str, password: str) -> Row | None:
    """The account, if the password is right.

    One check at a time. With several at once, someone could send a hundred guesses in the
    same moment, and all of them would pass before the first mistake is counted.

    A check takes about 50 ms on purpose, and our library lets nothing else run in this process
    meanwhile. The proxy and the operator screen are other processes, so they do not notice.
    """
    async with app.hashing:
        if wait := wait_before_login(app.db, app.vault.tag(username)):
            raise HTTPException(429, f"Too many wrong tries. Wait {wait} seconds.", {"retry-after": str(wait)})
        find = "SELECT * FROM users WHERE username = ? AND active = 1"
        user = app.db.one(find, username)
        # Always do the slow check. Otherwise a quick answer reveals that a name does not exist.
        right = await asyncio.to_thread(password_matches, password, user["password"] if user else app.nobody)
        now = app.db.one(find, username)  # an admin may have changed the account during the check
        if right and user and now and now["password"] == user["password"]:
            return now
        _mistake(app, username, known=user is not None)
        return None


@router.post("/login")
async def login(body: Login, request: Request, response: Response, app: App) -> dict[str, Any]:
    if not from_our_page(request, app):
        raise HTTPException(403, "This request did not come from the Faultline page.")
    user = await checked(app, body.username, body.password)
    if user is None:
        if app.db.value("SELECT count(*) FROM users WHERE username = ?", body.username):
            app.record(None, "Login failed", f"Wrong password for {body.username!r}, or the account is switched off.",
                       kind="login", username=body.username)
        else:
            app.record(None, "Login failed", "Someone typed a username that does not exist.", kind="login", once="login")
        raise HTTPException(401, "The username or the password is wrong.")
    if user["totp_on"]:
        if not body.code:
            app.record(None, "Waiting for the code", f"The password for {user['username']} was right. The two-factor code "
                       "is still missing.", kind="login", once=f"code {user['username']}")
            return {"need_code": True}
        sealed = app.vault.open(user["totp_secret"], f"user:{user['id']}")
        step = check_code(sealed, body.code, user["totp_step"]) if sealed else None
        # The condition on totp_step means that two logins at once cannot use the same code.
        if step is None or not app.db.run("UPDATE users SET totp_step = ? WHERE id = ? AND totp_step < ?", step,
                                          user["id"], step):
            _mistake(app, body.username, known=True)
            app.record(None, "Login failed", f"The password for {user['username']} was right, but the two-factor code was "
                       "wrong or already used.", kind="login", username=user["username"])
            raise HTTPException(401, "The code is wrong or was already used.")
    app.db.run("DELETE FROM login_failures WHERE name_tag = ?", app.vault.tag(body.username))
    if before := request.cookies.get(SESSION_COOKIE):  # this browser is about to forget it, so end it
        app.end_sessions("token_hash = ?", hash_token(before))
    token = start_session(app.db, user["id"])
    person = person_for(app.db, token)
    assert person
    _cookie(app, response, SESSION_COOKIE, token)
    _give_pass(app, response, person)
    app.record(person, "Logged in", f"{person.username} logged in.", kind="login")
    return _describe(app, person)


@router.post("/logout")
async def logout(me: AnyPerson, response: Response, app: App) -> dict[str, Any]:
    app.end_sessions("token_hash = ?", me.session)
    for name in (SESSION_COOKIE, passes.COOKIE):
        response.delete_cookie(name, path="/")
    app.record(me, "Logged out", f"{me.username} logged out.", kind="login")
    return {"ok": True}


@router.get("/me")
async def who_am_i(me: AnyPerson, response: Response, app: App) -> dict[str, Any]:
    """The web app calls this every few minutes, which also renews the signed pass."""
    _give_pass(app, response, me)
    return _describe(app, me)


@router.post("/me/password")
async def change_password(body: NewPassword, me: AnyPerson, app: App) -> dict[str, Any]:
    user = await checked(app, me.username, body.old)
    if user is None:
        raise HTTPException(403, "The old password is wrong.")
    if problem := weak(body.new, me.username):
        raise HTTPException(422, problem)
    if body.new == body.old:
        raise HTTPException(422, "Choose a different password.")
    hashed = await app.hash(body.new)
    # Only if it is still the password that was checked. An admin may have reset the account meanwhile,
    # because a thief is using it, and then the thief must not win.
    if not app.db.run("UPDATE users SET password = ?, must_change = 0 WHERE id = ? AND password = ?", hashed, me.id,
                      user["password"]):
        raise HTTPException(409, "Your account was changed in the meantime. Log in again.")
    app.end_sessions("user_id = ? AND token_hash <> ?", me.id, me.session)
    app.record(me, "Password changed", f"{me.username} chose a new password. Other sessions were ended.", kind="account")
    return {"ok": True, "message": "Your password is changed. Other sessions were ended."}


@router.post("/me/two-factor/start")
async def start_two_factor(me: Me, app: App) -> dict[str, Any]:
    if me.two_factor:
        raise HTTPException(409, "Two-factor login is already on.")
    secret = new_totp_secret()
    app.db.run("UPDATE users SET totp_secret = ? WHERE id = ?", app.vault.seal(secret, f"user:{me.id}"), me.id)
    uri = totp_uri(secret, me.username)
    size, path = qr_path(uri)
    return {"secret": uri.split("secret=")[1].split("&")[0], "qr": {"size": size, "path": path}}


@router.post("/me/two-factor/enable")
async def enable_two_factor(body: Code, me: Me, app: App) -> dict[str, Any]:
    """Only switched on after one correct code, so nobody locks themselves out."""
    row = app.db.one("SELECT totp_secret, totp_step FROM users WHERE id = ? AND totp_on = 0", me.id)
    secret = app.vault.open(row["totp_secret"], f"user:{me.id}") if row and row["totp_secret"] else None
    if row is None or secret is None:
        raise HTTPException(409, "Start the set-up again.")
    step = check_code(secret, body.code, row["totp_step"])
    if step is None:
        raise HTTPException(422, "The code is wrong. Check the clock on your phone.")
    app.db.run("UPDATE users SET totp_on = 1, totp_step = ? WHERE id = ?", step, me.id)
    app.record(me, "Two-factor login on", f"{me.username} switched on two-factor login.", kind="account")
    return {"ok": True, "message": "Two-factor login is on."}


@router.post("/me/two-factor/disable")
async def disable_two_factor(body: Password, me: Me, app: App) -> dict[str, Any]:
    if await checked(app, me.username, body.password) is None:
        raise HTTPException(403, "The password is wrong.")
    app.db.run("UPDATE users SET totp_on = 0, totp_secret = NULL WHERE id = ?", me.id)
    app.record(me, "Two-factor login off", f"{me.username} switched off two-factor login.", kind="account")
    return {"ok": True, "message": "Two-factor login is off."}


@router.get("/people")
async def people(_: Me, app: App) -> list[dict[str, Any]]:
    """Names for the assign menu."""
    return app.people()

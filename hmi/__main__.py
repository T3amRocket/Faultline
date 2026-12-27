"""The operator screen (HMI) as a service.

It reads the PLC through Faultline, five times a second, and shows what it is
told. If the readings are false, this screen is wrong too. That is the point.

It checks the signed login pass by itself. So the burner stop keeps working for
an operator who is already logged in, even when the API or the database is down.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request as HttpRequest
from starlette.responses import JSONResponse
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from common import modbus, passes
from common.chain import ChainWriter, Journal
from common.events import SeenRequest, make_event
from common.keys import private_key, public_key
from common.registers import plc_registers
from common.service import Guard, Service, run

POLL_S = 0.2
NORMAL_LEVEL, NORMAL_PRESSURE = (35.0, 65.0), (8.0, 12.0)
TRIPPED, STARTING = 1, 2  # values of the PLC's status register
REASONS = {
    modbus.ILLEGAL_VALUE: "The command was refused as not allowed or dangerous. See Incidents for the reason.",
    modbus.ILLEGAL_ADDRESS: "The command was refused: that register cannot be written.",
    modbus.DEVICE_BUSY: "The command was refused for now. See Incidents for the reason.",
    modbus.NO_REPLY: "The controller did not answer. The command may not have arrived.",
}
TOO_LATE = "The burner was stopped after this command, so it was not sent. Send it again if it is still needed."


class Command(BaseModel):
    """One command from the operator. Registers that belong together go in one message."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    settings: dict[str, float] = Field(min_length=1, max_length=5)


class Implant(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: int = Field(ge=0, le=65535)
    values: list[int] = Field(min_length=1, max_length=10)


def banner(values: dict[str, float] | None) -> dict[str, str]:
    """What the operator is told in one line. It knows only the reported values."""
    if values is None:
        return {"kind": "lost", "text": "No connection to the controller"}
    if values["status"] == STARTING:
        return {"kind": "lost", "text": "The controller is starting"}
    if values["status"] == TRIPPED:
        return {"kind": "alarm", "text": "Boiler tripped"}
    if values["burner_enable"] == 0:
        return {"kind": "stopped", "text": "Burner stopped"}
    if not (NORMAL_LEVEL[0] <= values["level"] <= NORMAL_LEVEL[1]
            and NORMAL_PRESSURE[0] <= values["pressure"] <= NORMAL_PRESSURE[1]):
        return {"kind": "warn", "text": "Check level and pressure"}
    return {"kind": "normal", "text": "All normal"}


async def main(service: Service) -> None:
    site, registers = service.site, plc_registers()
    me, proxy = site.address("hmi", "ops"), site.address("faultline", "ops")
    reader, commands, stopper = (modbus.Client(proxy, site.modbus_port, me, 2.0) for _ in range(3))
    pass_key, ended = public_key(service.data, "pass"), passes.Ended(service.data)
    journal = Journal(ChainWriter(service.data / "evidence" / "hmi", "hmi", private_key(service.data, "hmi")), service.log)
    service.on_stop(journal.close)
    latest: dict[str, Any] = {"values": None, "banner": banner(None), "ms": 0}
    one_at_a_time, stops = asyncio.Lock(), 0

    async def poll() -> None:
        first, second = registers["level"].address, registers["pressure_sp"].address
        try:
            values = registers.decode_block(first, await reader.read(first, 8))
            values |= registers.decode_block(second, await reader.read(second, 5))
        except modbus.ModbusError:
            latest.update(values=None, banner=banner(None))
        else:
            latest.update(values=values, banner=banner(values), ms=round(time.time() * 1000))
        journal.tick()

    async def send(user: str, settings: dict[str, float], link: modbus.Client) -> JSONResponse:
        """Write to the PLC, and record who asked for it and how it ended."""
        names = sorted(settings, key=lambda n: registers[n].address)
        address = registers[names[0]].address
        try:
            values = registers.encode_block(settings)
        except ValueError:
            return JSONResponse({"ok": False, "message": "These settings cannot be sent together."}, 422)
        sent = registers.decode_block(address, values)  # rounded to what the controller can hold
        if any(abs(sent[n] - settings[n]) * registers[n].scale > 0.501 for n in names):
            return JSONResponse({"ok": False, "message": "The controller cannot hold this value."}, 422)
        text = ", ".join(f"{registers[n].label} = {registers[n].say(sent[n])}" for n in names)
        function = modbus.WRITE_ONE if len(values) == 1 else modbus.WRITE_MANY
        request = SeenRequest(function=function, address=address, values=values)

        def note(title: str, message: str) -> None:
            journal.add(make_event(type="action", layer="person", severity="info", action="logged", user=user, device="hmi",
                                   source=me, title=title, message=message, request=request))

        async def write() -> modbus.ModbusError | None:
            try:
                await link.write(address, values)
            except modbus.ModbusError as e:
                return e
            return None

        if link is stopper:  # a burner stop does not wait, not even for the paperwork
            problem = await write()
            note("Operator command", f"{user} sent {text}.")
        else:
            note("Operator command", f"{user} sent {text}.")
            problem = await write()
        if problem is None:
            return JSONResponse({"ok": True, "message": f"Sent: {text}."})
        note("Command refused", f"{text[0].upper()}{text[1:]} was refused. {problem}.")
        return JSONResponse({"ok": False, "code": problem.code, "message": REASONS.get(problem.code, str(problem))}, 409)

    def refuse(holder: passes.Pass, message: str) -> JSONResponse:
        """Someone who is logged in tried what is not theirs to do. That is worth a record."""
        journal.add_once(f"{holder.user}: {message}", make_event(
            type="action", layer="person", severity="info", action="logged", user=holder.user, device="hmi", source=me,
            title="Not allowed", message=f"{holder.user} was refused at the operator screen: {message}"))
        return JSONResponse({"ok": False, "message": message}, 403)

    def operator(request: HttpRequest, grace: float = 0) -> passes.Pass | JSONResponse:
        """Check signature, time, role and that the request came from our own page."""
        holder = passes.check(pass_key, request.cookies.get(passes.COOKIE))
        if holder is None or not holder.valid(grace=grace) or holder in ended:
            return JSONResponse({"ok": False, "message": "Please log in again."}, 401)
        if request.headers.get("origin") not in site.web_origins or not holder.csrf_ok(
                request.headers.get("x-csrf-token")):
            return refuse(holder, "This request did not come from the Faultline page.")
        if "operator" not in holder.roles:
            return refuse(holder, "Only an operator can do this.")
        return holder

    async def command(request: HttpRequest) -> JSONResponse:
        holder = operator(request)
        if isinstance(holder, JSONResponse):
            return holder
        try:
            settings = Command.model_validate_json(await request.body()).settings
        except ValidationError:
            return JSONResponse({"ok": False, "message": "The command is not complete."}, 422)
        if any(n not in registers.by_name or registers[n].writer != "hmi" for n in settings):
            return JSONResponse({"ok": False, "message": "This setting does not exist."}, 422)
        before = stops
        async with one_at_a_time:
            if stops != before:  # it waited here, and a stop passed it. An older "start" must not undo that
                return JSONResponse({"ok": False, "message": TOO_LATE}, 409)
            return await send(holder.user, settings, commands)

    async def stop_burner(request: HttpRequest) -> JSONResponse:
        """Always available: own connection, no approval, and an expired pass is good enough."""
        nonlocal stops
        holder = operator(request, passes.STOP_GRACE_S)
        if isinstance(holder, JSONResponse):
            return holder
        stops += 1
        return await send(holder.user, {"burner_enable": 0}, stopper)

    async def live(socket: WebSocket) -> None:
        holder = passes.check(pass_key, socket.cookies.get(passes.COOKIE))
        if socket.headers.get("origin") not in site.web_origins or not holder or not holder.valid() or holder in ended:
            return await socket.close(1008)
        await socket.accept()
        with contextlib.suppress(WebSocketDisconnect, RuntimeError):
            while not service.stop.is_set() and holder.valid(grace=passes.STOP_GRACE_S) and holder not in ended:
                await socket.send_json(latest)
                await asyncio.sleep(POLL_S)
            await socket.close(1008)

    host, port = site.browser_host, site.browser_port("hmi")
    pages = Starlette(
        routes=[WebSocketRoute("/hmi/live", live), Route("/hmi/command", command, methods=["POST"]),
                Route("/hmi/burner/stop", stop_burner, methods=["POST"])],
        middleware=[Middleware(CORSMiddleware, allow_origins=sorted(site.web_origins), allow_credentials=True,
                               allow_methods=["POST"], allow_headers=["content-type", "x-csrf-token"])])
    await service.web(Guard(pages, {host}, hosts={f"{host}:{port}", f"localhost:{port}"}), host, port)

    async def implant(request: HttpRequest) -> JSONResponse:
        """Simulation only: stands in for an attacker who controls this screen.

        The command goes out from the screen's own approved address, and nothing is
        written to the operator log. An investigator can notice exactly that.
        """
        try:
            order = Implant.model_validate_json(await request.body())
        except ValidationError as e:
            return JSONResponse({"error": str(e)}, 422)
        try:
            await commands.write(order.address, order.values)
        except modbus.ModbusError as e:
            return JSONResponse({"accepted": False, "code": e.code})
        return JSONResponse({"accepted": True, "code": 0})

    hacked = Starlette(routes=[Route("/implant", implant, methods=["POST"])])
    await service.web(Guard(hacked, site.callers("hmi", "attack", "implant"), service.token),
                site.address("hmi", "attack"), site.port("implant"))
    service.spawn(service.every(POLL_S, poll))


if __name__ == "__main__":
    run("hmi", main)

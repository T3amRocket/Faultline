"""The boiler as a service: Modbus for the gateway, and a truth feed for the browser.

The truth feed exists so that people can see the lie. It needs a signed pass from
the login page. Faultline has no pass and no address on the list, so it cannot
read the true values. If it could, detecting an attack would prove nothing.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from collections.abc import Sequence

from starlette.applications import Starlette
from starlette.requests import Request as HttpRequest
from starlette.responses import JSONResponse
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from common import modbus, passes
from common.keys import public_key
from common.registers import field_holdings, field_inputs
from common.service import Guard, Service, run
from plant.model import Boiler

STEP_S = 0.1


async def main(service: Service) -> None:
    site = service.site
    boiler = Boiler(seed=int(os.environ.get("FAULTLINE_SEED", 0)) or int.from_bytes(os.urandom(4)))
    inputs, holdings = field_inputs(), field_holdings()
    pass_key, ended = public_key(service.data, "pass"), passes.Ended(service.data)

    # ---- Modbus, for the gateway
    def on_modbus(request: modbus.Request) -> Sequence[int]:
        if request.function == modbus.READ_INPUT and request.address + request.count <= len(inputs.by_name):
            block = inputs.encode_block(boiler.sensors().__dict__)
            return block[request.address:request.address + request.count]
        if request.is_write and (request.address, request.count) == (0, len(holdings.by_name)):
            values = holdings.decode_block(0, request.values)
            boiler.command(values["feed_valve_cmd"], values["burner_cmd"])
            return ()
        raise modbus.ModbusError(modbus.ILLEGAL_ADDRESS)

    await modbus.serve(site.address("plant", "field"), site.modbus_port,
                       site.callers("plant", "field", "modbus"), on_modbus)

    # ---- truth feed, for the browser
    async def truth(socket: WebSocket) -> None:
        holder = passes.check(pass_key, socket.cookies.get(passes.COOKIE))
        if socket.headers.get("origin") not in site.web_origins or not holder or not holder.valid() or holder in ended:
            return await socket.close(1008)
        await socket.accept()
        with contextlib.suppress(WebSocketDisconnect, RuntimeError):
            while not service.stop.is_set() and holder.valid(grace=passes.STOP_GRACE_S) and holder not in ended:
                await socket.send_json(boiler.truth())
                await asyncio.sleep(0.25)
            await socket.close(1008)

    host, port = site.browser_host, site.browser_port("truth")
    pages = Starlette(routes=[WebSocketRoute("/truth", truth)])
    await service.web(Guard(pages, {host}, hosts={f"{host}:{port}", f"localhost:{port}"}), host, port)

    # ---- simulation control, for the attack range's Reset button
    async def reset(_: HttpRequest) -> JSONResponse:
        boiler.reset()
        service.log.info("the boiler was reset")
        return JSONResponse({"ok": True})

    control = Starlette(routes=[Route("/reset", reset, methods=["POST"])])
    await service.web(Guard(control, site.callers("plant", "attack", "sim"), service.token),
                site.address("plant", "attack"), site.port("sim"))

    # ---- physics
    async def beat() -> None:
        before = boiler.trip
        boiler.step(STEP_S)
        if boiler.trip and not before:
            service.log.warning("the boiler tripped: %s", boiler.trip)

    service.spawn(service.every(STEP_S, beat))


if __name__ == "__main__":
    run("plant", main)

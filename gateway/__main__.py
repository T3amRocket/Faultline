"""The gateway as a service: Modbus on both sides, plus the attacker's tamper port."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request as HttpRequest
from starlette.responses import JSONResponse
from starlette.routing import Route

from common import modbus
from common.registers import field_holdings, field_inputs
from common.service import Guard, Service, run
from gateway.core import SAMPLE_S, Gateway, Mode
from plant.model import Reading

STALE_AFTER_S = 1.0


class Tamper(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Mode
    rate: float = Field(0, ge=-10, le=10)


async def main(service: Service) -> None:
    site = service.site
    gateway, inputs, holdings = Gateway(), field_inputs(), field_holdings()
    size = len(inputs.by_name)
    boiler = modbus.Client(site.address("plant", "field"), site.modbus_port, site.address("gateway", "field"), 0.5)
    loop = asyncio.get_running_loop()
    shown: list[int] = []
    updated = 0.0

    async def sample() -> None:
        nonlocal shown, updated
        try:
            raw = await boiler.read(0, size, modbus.READ_INPUT)
        except modbus.ModbusError:
            return  # keep the old values; they are refused below once they are stale
        shown = inputs.encode_block(gateway.pass_on(Reading(**inputs.decode_block(0, raw))).__dict__)
        updated = loop.time()

    async def on_modbus(request: modbus.Request) -> Sequence[int]:
        if request.function == modbus.READ_INPUT and request.address + request.count <= size:
            if loop.time() - updated > STALE_AFTER_S:
                raise modbus.ModbusError(modbus.NO_REPLY)  # never pass off old numbers as new
            return shown[request.address:request.address + request.count]
        if request.is_write and (request.address, request.count) == (0, len(holdings.by_name)):
            await boiler.write(0, request.values)
            return ()
        raise modbus.ModbusError(modbus.ILLEGAL_ADDRESS)

    await modbus.serve(site.address("gateway", "field"), site.modbus_port,
                       site.callers("gateway", "field", "modbus"), on_modbus)

    async def tamper(request: HttpRequest) -> JSONResponse:
        """Simulation only: stands in for an attacker who has taken over this box."""
        if request.method == "POST":
            try:
                order = Tamper.model_validate_json(await request.body())
                gateway.set_mode(order.mode, order.rate)
            except (ValidationError, ValueError) as e:
                return JSONResponse({"error": str(e)}, 400)
            service.log.info("tamper mode is now %s (rate %s)", order.mode, order.rate)
        return JSONResponse({"mode": gateway.mode, "rate": gateway.rate})

    control = Starlette(routes=[Route("/tamper", tamper, methods=["GET", "POST"])])
    await service.web(Guard(control, site.callers("gateway", "attack", "tamper"), service.token),
                site.address("gateway", "attack"), site.port("tamper"))
    service.spawn(service.every(SAMPLE_S, sample))


if __name__ == "__main__":
    run("gateway", main)

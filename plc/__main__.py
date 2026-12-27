"""The PLC as a service. It answers Modbus on the control network only.

It also has an address on the field network, but there it only makes calls. If it
listened there too, a hacked gateway could write to it and skip Faultline.
"""

from __future__ import annotations

import asyncio
import os

from common import modbus
from common.registers import field_holdings, field_inputs
from common.service import Service, run
from plc.softplc import CYCLE_S, SoftPlc


async def main(service: Service) -> None:
    site = service.site
    plc, inputs, holdings = SoftPlc(), field_inputs(), field_holdings()
    if os.environ.get("FAULTLINE_RESTARTED"):
        # We crashed and were started again. A burner must never come on by itself,
        # so an operator has to start it.
        plc.memory[plc.map["burner_enable"].address] = 0
        service.log.warning("restarted after a crash: the burner stays off until an operator starts it")
    gateway = modbus.Client(site.address("gateway", "field"), site.modbus_port, site.address("plc", "field"), 0.5)

    loop = asyncio.get_running_loop()
    last = loop.time()

    async def cycle() -> None:
        nonlocal last
        try:
            readings = inputs.decode_block(0, await gateway.read(0, len(inputs.by_name), modbus.READ_INPUT))
        except modbus.ModbusError:
            readings = None
        # A turn takes much longer when the gateway does not answer, so count real seconds. But at most one
        # per turn, or the boiler would trip whenever the computer wakes up from sleep.
        now = loop.time()
        commands = plc.cycle(readings, min(now - last, 1.0))
        last = now
        try:
            await gateway.write(0, holdings.encode_block(commands))
        except modbus.ModbusError:
            pass  # tried again in the next cycle

    await modbus.serve(site.address("plc", "control"), site.modbus_port,
                       site.callers("plc", "control", "modbus"), plc.handle)
    service.spawn(service.every(CYCLE_S, cycle))


if __name__ == "__main__":
    run("plc", main)

"""Run the proxy as a service: python -m faultline.proxy"""

from common.service import Service, run
from faultline.proxy.server import Proxy


async def main(service: Service) -> None:
    proxy = Proxy(service)
    await proxy.start()
    service.on_stop(proxy.finish)


if __name__ == "__main__":
    run("faultline", main)

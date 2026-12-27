"""Run the API and web app: python -m api"""

from api.app import create_app
from api.backend import Backend
from common.service import Service, run


async def main(service: Service) -> None:
    backend = Backend(service)
    await backend.start()
    site = service.site
    await service.web(create_app(backend), site.browser_host, site.browser_port("web"))


if __name__ == "__main__":
    run("api", main)

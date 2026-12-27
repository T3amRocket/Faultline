"""The safety catch. Every attack asks here before it sends anything."""

from __future__ import annotations

import ipaddress

from common.site import Site


class NotOurDevice(Exception):
    """The target is not one of our own simulated devices."""


def check(site: Site, address: str) -> str:
    """Return the address if it is ours. Otherwise refuse.

    Two independent checks. The address must be on the site map, and it must be a
    loopback address. Loopback traffic cannot leave this computer, so even a
    broken site map could never aim an attack at a real machine.
    """
    if not ipaddress.ip_address(address).is_loopback:
        raise NotOurDevice(f"{address} is not on this computer")
    if address not in site.names:
        raise NotOurDevice(f"{address} is not on the site map")
    return address

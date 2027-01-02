"""Which host in Convoy a host in Majakka is. Never a guess: the wrong one could restart."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from ipaddress import ip_address

from majakka.core.models import Host

from .api import ApiError, ConvoyHost

OS_TYPE = "check_point"
NAME = "convoy_name"  # the setting of a host of that type


def _same(address: str) -> str:
    try:
        return str(ip_address(address.strip()))
    except ValueError:
        return address.strip().rstrip(".").casefold()


def match(host: Host, hosts: Sequence[ConvoyHost]) -> ConvoyHost:
    """By the name that was entered for it, or else by its address, if only one has that:
    environments may overlap. Raises ApiError."""
    if name := str(host.settings.get(NAME) or "").strip():
        if found := next((h for h in hosts if h.key == name), None):
            return found
        raise ApiError(f"Convoy has no host {name!r}, which is the name in the host's settings.")
    address = _same(host.connection.address)
    at = [h for h in hosts if _same(h.address) == address]
    if not at:
        raise ApiError(f"Convoy has no host with the address {host.connection.address}.")
    if len(at) > 1:
        names = ", ".join(h.key for h in at)
        raise ApiError(
            f"Convoy has several hosts with the address {host.connection.address}: {names}. Enter "
            "the right one in the settings of the host."
        )
    return at[0]


def pairs(mine: Iterable[Host], hosts: Sequence[ConvoyHost]) -> tuple[dict[str, Host], list[str]]:
    """The hosts in Majakka by the key of theirs in Convoy, and why others have none."""
    found: dict[str, Host] = {}
    problems = []
    for host in mine:
        try:
            at = match(host, hosts)
        except ApiError as exc:
            problems.append(f"{host.name}: {exc}")
            continue
        if at.key in found:
            problems.append(f"{host.name}: {found[at.key].name} is the same host, {at.key}.")
            continue
        found[at.key] = host
    return found, problems

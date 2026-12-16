"""ICMP echo ("ping") from the Convoy host to a target.

Sent over an unprivileged ICMP datagram socket, so it needs neither a ``ping``
binary nor CAP_NET_RAW. Linux allows these for groups in
``net.ipv4.ping_group_range``, which container runtimes set to all groups by
default.

The result has three values, because "couldn't test" is not "no reply":

* ``True``: the target answered.
* ``False``: no answer within the timeout, or the send was refused on the way
  out. Something between Convoy and the target, or the target itself, drops
  ICMP echo.
* ``None``: this system can't send ICMP echo at all (no permission, or a
  platform without ping sockets), so nothing is known about the target.
"""

from __future__ import annotations

import contextlib
import socket
import struct
import time
from collections.abc import Callable
from typing import Any

_ECHO_REQUEST_V4 = 8
_ECHO_REPLY_V4 = 0
_ECHO_REQUEST_V6 = 128
_ECHO_REPLY_V6 = 129
_PAYLOAD = b"convoy-ping"

SocketFactory = Callable[[int, int, int], Any]


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total: int = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def echo_request(seq: int, *, v6: bool = False) -> bytes:
    """An ICMP (or ICMPv6) echo request. The identifier is left 0: a ping
    socket's kernel sets its own and routes replies back by it. The ICMPv6
    checksum covers a pseudo-header only the kernel knows, so it fills that
    one in itself."""
    kind = _ECHO_REQUEST_V6 if v6 else _ECHO_REQUEST_V4
    header = struct.pack("!BBHHH", kind, 0, 0, 0, seq)
    if v6:
        return header + _PAYLOAD
    checksum = _checksum(header + _PAYLOAD)
    return struct.pack("!BBHHH", kind, 0, checksum, 0, seq) + _PAYLOAD


def is_echo_reply(data: bytes, seq: int, *, v6: bool = False) -> bool:
    """Whether ``data`` is the echo reply to ``seq``. Tolerates a leading IPv4
    header, which some platforms deliver on ping sockets and Linux doesn't."""
    if not v6 and data and data[0] >> 4 == 4:
        data = data[(data[0] & 0x0F) * 4 :]
    if len(data) < 8:
        return False
    kind: int = data[0]
    reply_seq: int = struct.unpack("!H", data[6:8])[0]
    return kind == (_ECHO_REPLY_V6 if v6 else _ECHO_REPLY_V4) and reply_seq == seq


def icmp_ping(
    address: str,
    *,
    attempts: int = 2,
    timeout: float = 1.0,
    socket_factory: SocketFactory = socket.socket,
) -> bool | None:
    """Ping ``address`` up to ``attempts`` times, ``timeout`` seconds each.
    Never raises. See the module docstring for what each result means."""
    try:
        family, _type, _proto, _canon, sockaddr = socket.getaddrinfo(
            address, None, type=socket.SOCK_DGRAM
        )[0]
    except (OSError, IndexError, UnicodeError):
        return None  # can't even resolve it here: nothing learned about ICMP
    v6 = family == socket.AF_INET6
    proto = socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP
    try:
        sock = socket_factory(family, socket.SOCK_DGRAM, proto)
    except (OSError, ValueError):
        return None  # no ping sockets for this process or platform
    try:
        for seq in range(1, attempts + 1):
            try:
                sock.sendto(echo_request(seq, v6=v6), sockaddr)
            except OSError:
                continue  # e.g. no route, or refused by a local firewall
            deadline = time.monotonic() + timeout
            while (remaining := deadline - time.monotonic()) > 0:
                sock.settimeout(remaining)
                try:
                    data, _peer = sock.recvfrom(1024)
                except TimeoutError:
                    break
                except OSError:
                    break  # an ICMP error (e.g. unreachable) surfaced on the socket
                if is_echo_reply(data, seq, v6=v6):
                    return True
        return False
    finally:
        with contextlib.suppress(OSError):
            sock.close()


def describe(result: bool | None) -> str:
    """One line for a job log or a refresh's log entry."""
    if result is True:
        return "ping from Convoy: the host replies"
    if result is False:
        return (
            "ping from Convoy: no reply (ICMP echo is probably blocked between Convoy and the host)"
        )
    return "ping from Convoy: not tested (this system can't send ICMP echo)"


__all__ = ["describe", "echo_request", "icmp_ping", "is_echo_reply"]

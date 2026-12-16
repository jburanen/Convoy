"""ICMP echo from Convoy (netcheck.py), against a fake socket: no network."""

from __future__ import annotations

import socket
import struct
from typing import Any

import pytest

from convoy import netcheck
from convoy.netcheck import _checksum, describe, echo_request, icmp_ping, is_echo_reply

# conftest stubs netcheck.icmp_ping for every test; the import above binds the
# real one before that patch, which is the one exercised here.


def _reply(seq: int, *, kind: int = 0) -> bytes:
    return struct.pack("!BBHHH", kind, 0, 0, 4242, seq) + b"convoy-ping"


class FakeSocket:
    def __init__(self, replies: list[bytes | type[BaseException] | BaseException]) -> None:
        self.replies = list(replies)
        self.sent: list[bytes] = []
        self.closed = False

    def settimeout(self, value: float) -> None:
        pass

    def sendto(self, data: bytes, addr: Any) -> int:
        self.sent.append(data)
        return len(data)

    def recvfrom(self, n: int) -> tuple[bytes, Any]:
        if not self.replies:
            raise TimeoutError
        item = self.replies.pop(0)
        if isinstance(item, BaseException) or (
            isinstance(item, type) and issubclass(item, BaseException)
        ):
            raise item
        return item, ("192.0.2.10", 0)

    def close(self) -> None:
        self.closed = True


def _factory(sock: FakeSocket) -> Any:
    def make(family: int, kind: int, proto: int) -> FakeSocket:
        assert kind == socket.SOCK_DGRAM
        assert proto == socket.IPPROTO_ICMP
        return sock

    return make


def test_echo_request_checksum_verifies() -> None:
    packet = echo_request(3)
    assert packet[0] == 8 and struct.unpack("!H", packet[6:8])[0] == 3
    assert _checksum(packet) == 0  # a correct checksum sums to zero


def test_reply_matching() -> None:
    assert is_echo_reply(_reply(1), 1)
    assert not is_echo_reply(_reply(2), 1)  # someone else's sequence
    assert not is_echo_reply(_reply(1, kind=3), 1)  # destination unreachable
    assert not is_echo_reply(b"\x00\x00", 1)
    ip_header = bytes([0x45]) + bytes(19)
    assert is_echo_reply(ip_header + _reply(1), 1)  # platforms that keep the IP header


def test_reply_means_reachable() -> None:
    sock = FakeSocket([_reply(1)])
    assert icmp_ping("192.0.2.10", socket_factory=_factory(sock)) is True
    assert sock.closed


def test_second_attempt_can_succeed() -> None:
    sock = FakeSocket([TimeoutError, _reply(2)])
    assert icmp_ping("192.0.2.10", timeout=0.05, socket_factory=_factory(sock)) is True
    assert len(sock.sent) == 2


def test_no_reply_means_blocked() -> None:
    sock = FakeSocket([])
    assert icmp_ping("192.0.2.10", attempts=2, timeout=0.05, socket_factory=_factory(sock)) is False
    assert len(sock.sent) == 2 and sock.closed


def test_icmp_error_on_socket_means_blocked() -> None:
    sock = FakeSocket([OSError("host unreachable"), OSError("host unreachable")])
    assert icmp_ping("192.0.2.10", timeout=0.05, socket_factory=_factory(sock)) is False


def test_no_ping_socket_permission_means_untested() -> None:
    def refuse(family: int, kind: int, proto: int) -> Any:
        raise PermissionError("Operation not permitted")

    assert icmp_ping("192.0.2.10", socket_factory=refuse) is None


def test_unresolvable_address_means_untested(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_a: object, **_k: object) -> Any:
        raise socket.gaierror("no such host")

    monkeypatch.setattr(netcheck.socket, "getaddrinfo", fail)
    assert icmp_ping("nowhere.invalid", socket_factory=_factory(FakeSocket([]))) is None


def test_describe() -> None:
    assert "replies" in describe(True)
    assert "probably blocked" in describe(False)
    assert "not tested" in describe(None)

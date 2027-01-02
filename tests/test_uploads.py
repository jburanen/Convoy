"""Uploads with a ticket: one file, once, and from Majakka's pages only."""

from __future__ import annotations

import errno
import io
import shutil
import socket
import threading
import time
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import uvicorn
from fastapi.testclient import TestClient

from convoy.config import MAJAKKA_URL_ENV, Config, url_origin
from convoy.credentials import MASTER_KEY_ENV
from convoy.errors import ConfigError
from convoy.store import utcnow
from convoy.web.app import create_app
from convoy.web.auth import SESSION_COOKIE_NAME

from .test_api_v1 import _make_token
from .test_web_api import AUTH_SETTINGS, _config, _fake_auth, _login

MAJAKKA = "https://majakka.example.lan"
CONTENT = b"raw package bytes" * 1000
URL = "/api/v1/uploads"


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv(MASTER_KEY_ENV, "api test master key")
    config = _config(tmp_path).model_copy(update={"majakka_url": f"{MAJAKKA}/"})
    app = create_app(config, authenticator=_fake_auth(), auth_settings=AUTH_SETTINGS)
    with TestClient(app) as c:
        _login(c)
        yield c


@pytest.fixture
def deploy(client: TestClient) -> dict[str, str]:
    return _make_token(client, "deploy")


def _ticket(c: TestClient, headers: dict[str, str], **extra: Any) -> dict[str, str]:
    body = {"filename": "jhf.tgz", "size": len(CONTENT), **extra}
    resp = c.post(URL, headers=headers, json=body)
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['ticket']}"}


def _files(c: TestClient) -> list[str]:
    directory: Path = c.app.state.packages.directory  # type: ignore[attr-defined]
    return sorted(p.name for p in directory.iterdir())


def test_a_ticket_uploads_its_file(client: TestClient, deploy: dict[str, str]) -> None:
    ticket = _ticket(client, deploy, user="alice")
    client.cookies.clear()
    resp = client.put(f"{URL}/jhf.tgz", headers=ticket, content=CONTENT)
    assert resp.status_code == 200, resp.text
    job = resp.json()
    assert job["status"] == "succeeded" and job["kind"] == "pkgs.upload"
    assert job["username"] == "alice via test deploy" and job["package"] == "jhf.tgz"
    assert _files(client) == ["jhf.tgz"]
    stored = client.app.state.packages.path_for("jhf.tgz")  # type: ignore[attr-defined]
    assert stored.read_bytes() == CONTENT


def test_a_ticket_works_once(client: TestClient, deploy: dict[str, str]) -> None:
    ticket = _ticket(client, deploy)
    assert client.put(f"{URL}/jhf.tgz", headers=ticket, content=CONTENT).status_code == 200
    again = client.put(f"{URL}/jhf.tgz", headers=ticket, content=CONTENT)
    assert again.status_code == 401 and "ticket" in again.json()["detail"]


def test_a_ticket_expires(
    client: TestClient, deploy: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh, old = _ticket(client, deploy), _ticket(client, deploy)
    monkeypatch.setattr("convoy.web.uploads.utcnow", lambda: utcnow() + timedelta(seconds=290))
    assert client.put(f"{URL}/jhf.tgz", headers=fresh, content=CONTENT).status_code == 200
    monkeypatch.setattr("convoy.web.uploads.utcnow", lambda: utcnow() + timedelta(seconds=301))
    assert client.put(f"{URL}/jhf.tgz", headers=old, content=CONTENT).status_code == 401


def test_a_running_upload_may_take_longer(
    client: TestClient, deploy: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The time is only looked at when the upload starts."""
    ticket = _ticket(client, deploy)

    def body() -> Iterator[bytes]:
        yield CONTENT[:100]
        monkeypatch.setattr("convoy.web.uploads.utcnow", lambda: utcnow() + timedelta(hours=1))
        yield CONTENT[100:]

    assert client.put(f"{URL}/jhf.tgz", headers=ticket, content=body()).status_code == 200


def test_another_name_or_size_is_refused(client: TestClient, deploy: dict[str, str]) -> None:
    def chunked(content: bytes) -> Iterator[bytes]:  # no Content-Length to look at
        yield from (content[i : i + 4096] for i in range(0, len(content), 4096))

    for name, content in (
        ("other.tgz", CONTENT),
        ("jhf.tgz", CONTENT + b"x"),
        ("jhf.tgz", CONTENT[:-1]),
        ("jhf.tgz", chunked(CONTENT + b"x")),
        ("jhf.tgz", chunked(CONTENT[:-1])),
        ("jhf.tgz", b""),
    ):
        ticket = _ticket(client, deploy)
        resp = client.put(f"{URL}/{name}", headers=ticket, content=content)
        assert resp.status_code == 400 and "ticket is for" in resp.json()["detail"], resp.text
    assert _files(client) == []


def test_bad_names_and_sizes_get_no_ticket(
    client: TestClient, deploy: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("../x.tgz", "a b.tgz", "a;b.tgz", ".hidden"):
        body = {"filename": name, "size": 1}
        assert client.post(URL, headers=deploy, json=body).status_code == 400, name
    assert client.post(URL, headers=deploy, json={"filename": "a", "size": 0}).status_code == 422
    monkeypatch.setattr("convoy.web.uploads.MAX_UPLOAD_BYTES", 512)
    body = {"filename": "a.tgz", "size": 513}
    assert client.post(URL, headers=deploy, json=body).status_code == 413


class _Usage(NamedTuple):
    total: int
    used: int
    free: int


def test_a_full_disk_is_refused_before_and_after_the_ticket(
    client: TestClient, deploy: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    ticket = _ticket(client, deploy)
    monkeypatch.setattr(shutil, "disk_usage", lambda _: _Usage(1, 1, 1024))
    body = {"filename": "jhf.tgz", "size": 10}
    assert client.post(URL, headers=deploy, json=body).status_code == 507
    resp = client.put(f"{URL}/jhf.tgz", headers=ticket, content=CONTENT)
    assert resp.status_code == 507 and "free space" in resp.json()["detail"]
    assert _files(client) == []


def test_a_disk_that_fills_up_meanwhile_leaves_nothing(
    client: TestClient, deploy: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    class Full(io.FileIO):
        def write(self, data: Any) -> int:
            super().write(data[:10])
            raise OSError(errno.ENOSPC, "No space left on device")

    ticket = _ticket(client, deploy)
    monkeypatch.setattr(Path, "open", lambda self, mode="r": Full(str(self), mode))
    resp = client.put(f"{URL}/jhf.tgz", headers=ticket, content=CONTENT)
    monkeypatch.undo()
    assert resp.status_code == 507
    assert _files(client) == []


# -- who may use it ----------------------------------------------------------------


def test_only_a_ticket_opens_the_upload_and_it_opens_nothing_else(
    client: TestClient, deploy: dict[str, str]
) -> None:
    """The client is signed in to the UI as well: its cookie is no help."""
    assert client.cookies.get(SESSION_COOKIE_NAME)
    for headers in ({}, deploy, {"Authorization": "Bearer convoyup_nope"}):
        resp = client.put(f"{URL}/jhf.tgz", headers=headers, content=CONTENT)
        assert resp.status_code == 401
    ticket = _ticket(client, deploy)
    assert client.get("/api/v1/hosts", headers=ticket).status_code == 401
    assert client.post(URL, headers=ticket, json={"filename": "a", "size": 1}).status_code == 401


def test_revoking_the_token_ends_its_tickets(client: TestClient, deploy: dict[str, str]) -> None:
    ticket = _ticket(client, deploy)
    [row] = client.get("/api/tokens").json()
    client.delete(f"/api/tokens/{row['id']}")
    assert client.put(f"{URL}/jhf.tgz", headers=ticket, content=CONTENT).status_code == 401


def test_the_ticket_is_not_kept(client: TestClient, deploy: dict[str, str]) -> None:
    raw = _ticket(client, deploy)["Authorization"].removeprefix("Bearer ")
    tickets = client.app.state.upload_tickets  # type: ignore[attr-defined]
    assert raw not in repr(vars(tickets))


PREFLIGHT = {
    "Access-Control-Request-Method": "PUT",
    "Access-Control-Request-Headers": "authorization",
}


def test_majakka_is_answered(client: TestClient, deploy: dict[str, str]) -> None:
    origin = {"Origin": MAJAKKA}
    asked = client.options(f"{URL}/jhf.tgz", headers=origin | PREFLIGHT)
    assert asked.status_code == 204
    assert asked.headers["access-control-allow-origin"] == MAJAKKA
    assert asked.headers["access-control-allow-methods"] == "PUT"
    assert "authorization" in asked.headers["access-control-allow-headers"].lower()
    sent = client.put(f"{URL}/jhf.tgz", headers=origin | _ticket(client, deploy), content=CONTENT)
    assert sent.status_code == 200
    # A refusal too, so that the page can say why.
    refused = client.put(f"{URL}/jhf.tgz", headers=origin, content=CONTENT)
    assert refused.status_code == 401
    for resp in (asked, sent, refused):
        assert resp.headers["access-control-allow-origin"] == MAJAKKA
        assert resp.headers["vary"] == "Origin"
        assert "access-control-allow-credentials" not in resp.headers


@pytest.mark.parametrize(
    "origin",
    ["https://evil.example", "null", "http://majakka.example.lan", f"{MAJAKKA}:8443", ""],
)
def test_a_foreign_origin_is_refused(
    client: TestClient, deploy: dict[str, str], origin: str
) -> None:
    foreign = {"Origin": origin}
    ticket = _ticket(client, deploy)
    for resp in (
        client.options(f"{URL}/jhf.tgz", headers=foreign | PREFLIGHT),
        client.put(f"{URL}/jhf.tgz", headers=foreign | ticket, content=CONTENT),
    ):
        assert resp.status_code == 403
        assert "access-control-allow-origin" not in resp.headers
    assert _files(client) == []


def test_no_other_path_answers_another_origin(client: TestClient, deploy: dict[str, str]) -> None:
    origin = {"Origin": MAJAKKA}
    for path in ("/api/v1/hosts", URL, "/api/v1/status", "/api/packages", "/health"):
        for resp in (
            client.options(path, headers=origin | PREFLIGHT),
            client.get(path, headers=origin | deploy),
        ):
            assert not [h for h in resp.headers if h.startswith("access-control-")], path


def test_without_the_setting_no_origin_is_answered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with TestClient(create_app(_config(tmp_path))) as c:
        resp = c.options(f"{URL}/jhf.tgz", headers={"Origin": MAJAKKA} | PREFLIGHT)
        assert resp.status_code == 403


@pytest.mark.parametrize(
    ("url", "origin"),
    [
        ("https://Majakka.example.lan/", "https://majakka.example.lan"),
        ("https://majakka.example.lan:443", "https://majakka.example.lan"),
        ("http://192.0.2.5:8081/some/path", "http://192.0.2.5:8081"),
        ("http://[2001:db8::1]:80", "http://[2001:db8::1]"),
    ],
)
def test_url_origin(url: str, origin: str) -> None:
    assert url_origin(url) == origin


@pytest.mark.parametrize(
    "url", ["*", "https://*", "majakka.lan", "ftp://x", "https://a@b", "https://x:y", "null"]
)
def test_a_wrong_address_stops_the_start(url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(MAJAKKA_URL_ENV, url)
    with pytest.raises(ConfigError, match="web address"):
        Config.load()


# -- request ids -------------------------------------------------------------------


def test_a_repeated_request_id_returns_the_upload(
    client: TestClient, deploy: dict[str, str]
) -> None:
    first, second = (_ticket(client, deploy, request_id="u1") for _ in range(2))  # no answer yet
    job = client.put(f"{URL}/jhf.tgz", headers=first, content=CONTENT).json()
    assert client.put(f"{URL}/jhf.tgz", headers=second, content=CONTENT).json()["id"] == job["id"]
    body = {"filename": "jhf.tgz", "size": len(CONTENT), "request_id": "u1"}
    again = client.post(URL, headers=deploy, json=body).json()
    assert again["ticket"] is None and again["job"]["id"] == job["id"]
    assert len(client.get("/api/v1/jobs", headers=deploy).json()) == 1
    assert _files(client) == ["jhf.tgz"]
    other = client.post(URL, headers=deploy, json={**body, "size": 5})
    assert other.status_code == 409


# -- a real connection that breaks -------------------------------------------------


def test_a_broken_upload_leaves_no_file(client: TestClient, deploy: dict[str, str]) -> None:
    """Through uvicorn, as only a real server has a connection to lose."""
    ticket = _ticket(client, deploy)["Authorization"]
    app = client.app
    config = uvicorn.Config(app, port=0, lifespan="off", log_level="error")  # type: ignore[arg-type]
    server = uvicorn.Server(config)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=server.run, args=([listener],), daemon=True)
        thread.start()
        try:
            with socket.create_connection(listener.getsockname()) as conn:
                head = (
                    f"PUT {URL}/jhf.tgz HTTP/1.1\r\nHost: convoy\r\n"
                    f"Authorization: {ticket}\r\nContent-Length: {len(CONTENT)}\r\n\r\n"
                )
                conn.sendall(head.encode() + CONTENT[:5000])
                assert _eventually(lambda: bool(_files(client)))  # it is being written
            assert _eventually(lambda: not _files(client))
        finally:
            server.should_exit = True
            thread.join(10)
    assert client.get("/api/v1/packages", headers=deploy).json() == []
    assert client.get("/api/v1/jobs", headers=deploy).json() == []


def _eventually(check: Any) -> bool:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.02)
    return False


def test_an_upload_that_stands_still_is_dropped(
    client: TestClient, deploy: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("convoy.web.uploads._IDLE_SECONDS", 0.2)
    ticket = _ticket(client, deploy)["Authorization"]
    server = uvicorn.Server(
        uvicorn.Config(client.app, port=0, lifespan="off", log_level="error")  # type: ignore[arg-type]
    )
    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=server.run, args=([listener],), daemon=True)
        thread.start()
        try:
            with socket.create_connection(listener.getsockname(), timeout=10) as conn:
                head = (
                    f"PUT {URL}/jhf.tgz HTTP/1.1\r\nHost: convoy\r\n"
                    f"Authorization: {ticket}\r\nContent-Length: {len(CONTENT)}\r\n\r\n"
                )
                conn.sendall(head.encode() + CONTENT[:5000])
                assert b" 408 " in conn.recv(4096).split(b"\r\n")[0]
            assert _eventually(lambda: not _files(client))
        finally:
            server.should_exit = True
            thread.join(10)

"""Without the web UI: the token API is the only way in, and nothing is lost on the way."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from starlette.routing import BaseRoute

from convoy.credentials import MASTER_KEY_ENV
from convoy.errors import ConfigError
from convoy.jobs import JobContext
from convoy.store import Store
from convoy.web.api_tokens import ApiTokenManager, TokenScope
from convoy.web.app import create_app
from convoy.web.auth import (
    ALLOW_NO_AUTH_ENV,
    BASIC_AUTH_DISABLE_ENV,
    BASIC_AUTH_PASSWORD_ENV,
    LDAP_URL_ENV,
)
from convoy.web.headless import UI_ENV, ui_enabled

from .fakes import make_factory
from .test_web_api import _config, transport

__all__ = ["transport"]  # a fixture

SETUP = "/api/v1/setup/environments"
MAJAKKA = "https://majakka.example.lan"
SECRET = "marker-ssh-password"


@pytest.fixture(autouse=True)
def environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """As in a new installation: the tests turn signing in off, which counts for nothing here."""
    monkeypatch.setenv(MASTER_KEY_ENV, "headless test master key")
    monkeypatch.delenv(BASIC_AUTH_DISABLE_ENV)
    monkeypatch.delenv(ALLOW_NO_AUTH_ENV)


@contextmanager
def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ui: str | None, **more: Any
) -> Iterator[TestClient]:
    """Start Convoy on the data in ``tmp_path``, with this CONVOY_UI."""
    monkeypatch.delenv(UI_ENV, raising=False)
    if ui is not None:
        monkeypatch.setenv(UI_ENV, ui)
    config = _config(tmp_path).model_copy(update={"majakka_url": MAJAKKA})
    with TestClient(create_app(config, **more), follow_redirects=False) as c:
        yield c


@pytest.fixture
def headless(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    with _run(tmp_path, monkeypatch, "off") as c:
        yield c


def _token(c: TestClient, scope: TokenScope = TokenScope.MANAGE) -> dict[str, str]:
    store: Store = c.app.state.store  # type: ignore[attr-defined]
    raw, _ = ApiTokenManager(store).create(f"test {scope}", scope, created_by="cli", expires_days=1)
    return {"Authorization": f"Bearer {raw}"}


def _routes(routes: list[BaseRoute]) -> list[tuple[str, str]]:
    """Every one, also those that are in no schema. Fails for a kind that it does not know,
    such as a mount, as that could serve anything."""
    found = []
    for route in routes:
        nested = getattr(route, "original_router", None)  # an included router, in some versions
        if nested is not None:
            found += _routes(nested.routes)
            continue
        assert isinstance(route, APIRoute), route
        found += [(method, route.path) for method in route.methods]
    return found


# ------------------------------------------------------------------ the setting
@pytest.mark.parametrize("value", ["", "on", "ON", "1", "true", "yes", " on "])
def test_the_ui_is_on(value: str) -> None:
    assert ui_enabled({UI_ENV: value}) and ui_enabled({})


@pytest.mark.parametrize("value", ["off", "Off", "0", "false", "no"])
def test_the_ui_is_off(value: str) -> None:
    assert not ui_enabled({UI_ENV: value})


def test_a_typo_opens_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(UI_ENV, "of")
    with pytest.raises(ConfigError, match=UI_ENV):
        create_app()


# ------------------------------------------------------------------ what is there
def test_every_route_but_health_wants_a_token_or_ticket(headless: TestClient) -> None:
    routes = _routes(headless.app.routes)  # type: ignore[attr-defined]
    assert {p for _, p in routes if not p.startswith("/api/v1/")} == {"/health"}
    assert len(routes) > 40  # so it did find them
    for method, path in routes:
        url = path.replace("{path:path}", "what/ever").replace("{", "").replace("}", "")
        # With everything that is no token: a password, a cookie, a made-up token.
        tries: list[dict[str, str]] = [
            {},
            {"Cookie": "convoy_session=x"},
            {"Authorization": "Basic YWRtaW46YWRtaW4="},
            {"Authorization": "Bearer convoy_x"},
        ]
        for headers in tries:
            resp = headless.request(method, url, headers=headers)
            if path == "/health":
                assert resp.status_code == 200
            elif method == "OPTIONS" and "/uploads/" in path:
                # A browser asks this before it sends the file, and never with a ticket. It
                # says nothing, and to a page that is not Majakka's that it may not.
                assert resp.content == b"" and "access-control-allow-origin" not in resp.headers
                foreign = headers | {"Origin": "https://evil.example"}
                assert headless.options(url, headers=foreign).status_code == 403
            else:
                assert resp.status_code == 401, (method, path, resp.status_code)


def test_the_ui_and_its_api_are_gone(headless: TestClient) -> None:
    gone = ["/", "/index.html", "/login.html", "/js/app.js", "/docs", "/redoc", "/openapi.json"]
    gone += ["/docs/oauth2-redirect", "/api/status", "/api/environments", "/api/auth/config"]
    gone += ["/api/jobs", "/api/api-tokens"]
    token = _token(headless)
    for path in gone:
        for headers in ({}, token):
            assert headless.get(path, headers=headers).status_code == 404, path
    login = {"username": "admin", "password": "admin"}
    assert headless.post("/api/auth/login", json=login).status_code == 404
    assert headless.get("/health").headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.parametrize("env", [{}, {BASIC_AUTH_DISABLE_ENV: "1", ALLOW_NO_AUTH_ENV: "1"}])
def test_signing_in_makes_no_difference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env: dict[str, str]
) -> None:
    """Also LDAP that is set up halfway, which stops a start with the UI."""
    for name, value in (env | {LDAP_URL_ENV: "ldaps://dc.example.lan"}).items():
        monkeypatch.setenv(name, value)
    with _run(tmp_path, monkeypatch, "off") as c:
        assert c.get("/api/v1/hosts").status_code == 401
        assert c.get("/api/v1/hosts", headers=_token(c)).status_code == 200


@pytest.mark.parametrize("ui", [None, "on"])
def test_with_the_ui_all_is_as_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ui: str | None
) -> None:
    with _run(tmp_path, monkeypatch, ui) as c:
        assert c.get("/health").status_code == 200
        assert c.get("/").headers["location"] == "/login.html"
        assert c.get("/login.html").status_code == 200
        assert c.get("/api/environments").status_code == 401
        login = {"username": "admin", "password": "admin"}
        assert c.post("/api/auth/login", json=login).status_code == 200
        assert c.get("/openapi.json").status_code == 200


# ------------------------------------------------------------------ working with it
def test_credentials_can_be_stored(headless: TestClient) -> None:
    _store_something(headless, _token(headless))


def _store_something(c: TestClient, headers: dict[str, str]) -> None:
    body: dict[str, Any] = {"name": "HQ", "store_credentials": True}
    made = c.post(SETUP, headers=headers, json=body)
    assert made.status_code == 201 and made.json()["store_credentials"], made.text
    body = {"name": "svc", "ssh_username": "svc", "ssh_password": SECRET, "expert_password": "x"}
    saved = c.post(f"{SETUP}/HQ/credential-sets", headers=headers, json=body)
    assert saved.json()["status"] == "succeeded", saved.text
    body = {"name": "fw-01", "address": "192.0.2.20", "role": "firewall", "credential_set": "svc"}
    saved = c.post(f"{SETUP}/HQ/firewalls", headers=headers, json=body)
    assert saved.json()["status"] == "succeeded", saved.text


def test_a_job_is_seen_and_cancelled_with_a_token(headless: TestClient) -> None:
    """As docs/headless.md has it, without Majakka."""
    headers = _token(headless, TokenScope.DEPLOY)

    async def work(context: JobContext) -> None:
        for _ in range(500):
            context.raise_if_cancelled()
            await asyncio.sleep(0.01)

    runner = headless.app.state.runner  # type: ignore[attr-defined]
    runner._handlers["cpuse.import"] = work
    runner.submit("cpuse.import", environment="default", target="fw-01")
    [job] = headless.get("/api/v1/jobs?active=true", headers=headers).json()
    assert job["host"] == "fw-01" and not job["finished"]
    at = f"/api/v1/jobs/{job['id']}"
    assert headless.get(f"{at}/events", headers=headers).status_code == 200
    assert headless.post(f"{at}/cancel", headers=headers).status_code == 202
    deadline = time.monotonic() + 10
    while not (now := headless.get(at, headers=headers).json())["finished"]:
        assert time.monotonic() < deadline
        time.sleep(0.05)
    assert now["status"] == "cancelled"
    assert headless.get("/api/v1/jobs?active=true", headers=headers).json() == []


def test_the_log_says_how_to_get_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """At the level that is logged unless someone changes it."""
    with _run(tmp_path, monkeypatch, "off") as c:
        said = capsys.readouterr().out
        assert "running headless" in said and "convoy token create" in said
        assert "authentication is DISABLED" not in said
        _token(c)
    with _run(tmp_path, monkeypatch, "off"):
        said = capsys.readouterr().out
        assert "running headless" in said and "convoy token create" not in said


# ------------------------------------------------------------------ and back
def test_there_and_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, transport: Any) -> None:
    factory = make_factory(transport)
    with _run(tmp_path, monkeypatch, None, client_factory=factory) as c:
        headers = _token(c)
        _store_something(c, headers)
        before = c.get(f"{SETUP}/HQ", headers=headers).json()
    with _run(tmp_path, monkeypatch, "off", client_factory=factory) as c:
        assert c.get(f"{SETUP}/HQ", headers=headers).json() == before
        # The stored login still opens, and is used.
        at = "/api/v1/environments/HQ/hosts/fw-01/refresh"
        assert c.post(at, headers=headers, json={}).json()["ready"]
    with (
        pytest.raises(ConfigError, match=BASIC_AUTH_PASSWORD_ENV),
        _run(tmp_path, monkeypatch, "on"),
    ):
        pass
    monkeypatch.setenv(BASIC_AUTH_PASSWORD_ENV, "a better password")
    with _run(tmp_path, monkeypatch, "on", client_factory=factory) as c:
        assert c.get(f"{SETUP}/HQ", headers=headers).json() == before
        login = {"username": "admin", "password": "admin"}
        assert c.post("/api/auth/login", json=login).status_code == 401
        login["password"] = "a better password"
        assert c.post("/api/auth/login", json=login).status_code == 200
        assert "HQ" in c.get("/api/environments").text


def test_a_password_that_was_changed_in_the_ui_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _run(tmp_path, monkeypatch, None) as c:
        c.app.state.auth.change_password("admin", "admin", "a better password")  # type: ignore[attr-defined]
    with _run(tmp_path, monkeypatch, "off"):
        pass
    with _run(tmp_path, monkeypatch, None) as c:
        assert c.get("/login.html").status_code == 200


def test_never_headless_may_keep_the_default_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for _ in range(2):
        with _run(tmp_path, monkeypatch, None) as c:
            assert c.get("/login.html").status_code == 200

"""`convoy token ...`, as run with docker exec beside the service."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from convoy.cli import app
from convoy.store import Store
from convoy.web.app import create_app

from .test_web_api import AUTH_SETTINGS, _config, _fake_auth

run = CliRunner()


@pytest.fixture
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text("paths:\n  db_path: state/orch.db\n", encoding="utf-8")
    monkeypatch.setenv("CONVOY_CONFIG", str(path))
    return path


def test_a_first_token_without_the_ui(tmp_path: Path, config: Path) -> None:
    service = create_app(_config(tmp_path), authenticator=_fake_auth(), auth_settings=AUTH_SETTINGS)
    with TestClient(service) as client:  # running, and nobody signed in
        made = run.invoke(app, ["token", "create", "majakka", "--scope", "deploy"])
        assert made.exit_code == 0, made.output
        token = made.stdout.strip()  # nothing else, so a script can capture it
        assert token.startswith("convoy_") and len(token.split()) == 1
        headers = {"Authorization": f"Bearer {token}"}
        status = client.get("/api/v1/status", headers=headers).json()
        assert status["token"] == "majakka" and status["scope"] == "deploy"

        listed = run.invoke(app, ["token", "list"]).stdout
        assert "majakka" in listed and "deploy" in listed and "cli" in listed
        assert token not in listed
        database = tmp_path / "state"
        assert not any(token.encode() in p.read_bytes() for p in database.glob("orch.db*"))

        assert run.invoke(app, ["token", "revoke", "majakka"]).exit_code == 0
        assert client.get("/api/v1/status", headers=headers).status_code == 401
        again = run.invoke(app, ["token", "revoke", "majakka"])
        assert again.exit_code == 1 and "majakka" in again.stderr


def test_defaults_are_read_and_a_year(tmp_path: Path, config: Path) -> None:
    store = Store(tmp_path / "state" / "orch.db")
    assert run.invoke(app, ["token", "create", "a"]).exit_code == 0
    assert run.invoke(app, ["token", "create", "b", "--expires-days", "0"]).exit_code == 0
    a, b = store.list_api_tokens()
    assert a.scope == "read" and a.expires_at and (a.expires_at - a.created_at).days == 365
    assert b.expires_at is None
    taken = run.invoke(app, ["token", "create", "a"])
    assert taken.exit_code == 1 and taken.stdout == "" and "already exists" in taken.stderr


def test_it_does_not_make_a_database_of_its_own(tmp_path: Path, config: Path) -> None:
    made = run.invoke(app, ["token", "create", "a"])
    assert made.exit_code == 1 and "start Convoy first" in made.stderr
    assert not (tmp_path / "state").exists()


def test_manage(tmp_path: Path, config: Path) -> None:
    store = Store(tmp_path / "state" / "orch.db")
    assert run.invoke(app, ["token", "create", "m", "--scope", "manage"]).exit_code == 0
    assert [t.scope for t in store.list_api_tokens()] == ["manage"]

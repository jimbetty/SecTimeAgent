from __future__ import annotations

import pytest
from click.testing import CliRunner

from cairn import cli


@pytest.fixture
def no_server(monkeypatch):
    calls: list[dict] = []
    monkeypatch.setattr(cli.db, "configure", lambda _path: None)
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    monkeypatch.delenv("CAIRN_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("CAIRN_ALLOW_UNAUTHENTICATED", raising=False)
    return calls


def test_serve_refuses_remote_bind_without_admin_token(no_server) -> None:
    result = CliRunner().invoke(cli.main, ["serve", "--host", "0.0.0.0"])
    assert result.exit_code != 0
    assert "CAIRN_ADMIN_TOKEN" in result.output
    assert no_server == []


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_serve_allows_loopback_without_token(no_server, host: str) -> None:
    result = CliRunner().invoke(cli.main, ["serve", "--host", host])
    assert result.exit_code == 0, result.output
    assert no_server[0]["host"] == host


def test_serve_allows_remote_bind_with_admin_token(no_server, monkeypatch) -> None:
    monkeypatch.setenv("CAIRN_ADMIN_TOKEN", "s3cret")
    result = CliRunner().invoke(cli.main, ["serve", "--host", "0.0.0.0"])
    assert result.exit_code == 0, result.output


def test_serve_explicit_unauthenticated_override(no_server, monkeypatch) -> None:
    monkeypatch.setenv("CAIRN_ALLOW_UNAUTHENTICATED", "1")
    result = CliRunner().invoke(cli.main, ["serve", "--host", "0.0.0.0"])
    assert result.exit_code == 0, result.output

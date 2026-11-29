from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cairn.race.bridge import RaceBridgeState, create_bridge_app
from cairn.race.client import RaceApiError

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_proxy(name: str):
    spec = importlib.util.spec_from_file_location(name, str(REPO_ROOT / "bench" / "token_proxy.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("path", ["/stats", "/tools", "/llm-logs"])
def test_proxy_telemetry_requires_token_when_configured(monkeypatch, tmp_path: Path, path: str) -> None:
    proxy = _load_proxy(f"token_proxy_auth_{path.strip('/').replace('-', '_')}")
    proxy.LOG = tmp_path / "tokens.jsonl"
    monkeypatch.setenv("PROXY_TELEMETRY_TOKEN", "telemetry-secret")
    with TestClient(proxy.app) as client:
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"X-Telemetry-Token": "wrong"}).status_code == 401
        assert client.get(path, headers={"X-Telemetry-Token": "telemetry-secret"}).status_code == 200
        assert client.get(path, headers={"Authorization": "Bearer telemetry-secret"}).status_code == 200
        assert client.get("/health").status_code == 200, "/health stays public for healthchecks"


def test_proxy_telemetry_open_without_token(monkeypatch, tmp_path: Path) -> None:
    proxy = _load_proxy("token_proxy_auth_open")
    proxy.LOG = tmp_path / "tokens.jsonl"
    monkeypatch.delenv("PROXY_TELEMETRY_TOKEN", raising=False)
    with TestClient(proxy.app) as client:
        assert client.get("/stats").status_code == 200


def test_proxy_listens_on_loopback_by_default(monkeypatch) -> None:
    proxy = _load_proxy("token_proxy_default_host")
    seen: dict = {}
    monkeypatch.setattr(proxy.uvicorn, "run", lambda app, **kwargs: seen.update(kwargs))
    monkeypatch.setattr(sys, "argv", ["token_proxy.py", "--route", "kimi=http://upstream.invalid"])
    proxy.main()
    assert seen["host"] == "127.0.0.1"


class _Race:
    def __init__(self):
        self.calls = 0

    def submit_flag(self, question_id: str, flag: str):
        self.calls += 1
        raise RaceApiError("AD-002002", "rate limited")

    def question_info(self, question_id: str):
        return {}


def test_bridge_health_hides_bindings_without_admin_token() -> None:
    state = RaceBridgeState(_Race())
    state.register_project("proj-secret-1", "q1", total_flag_num=2)
    with TestClient(create_bridge_app(state, admin_token="admin-tok")) as client:
        public = client.get("/bridge/health").json()
        assert public == {"ok": True, "active_bindings": 1}
        assert "proj-secret-1" not in str(public)
        wrong = client.get("/bridge/health", headers={"Authorization": "Bearer nope"}).json()
        assert wrong == {"ok": True, "active_bindings": 1}
        full = client.get("/bridge/health", headers={"Authorization": "Bearer admin-tok"}).json()
        assert full["active_bindings"][0]["project_id"] == "proj-secret-1"


def test_bridge_counts_failed_submissions() -> None:
    race = _Race()
    state = RaceBridgeState(race)
    binding = state.register_project("p1", "q1")
    res = state.submit_for_binding(binding, "flag{x}")
    assert res["ok"] is False and res["code"] == "AD-002002"
    assert binding.attempts == 1

"""Tests for race client attachment downloads and the MCP fallback client."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from cairn.race.client import (
    ERR_ATTACHMENT_TOO_LARGE,
    OfficialRaceClient,
    RaceApiError,
    StreamableMCPClient,
)

PAYLOAD = b"A" * 5000


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        self.server.seen_auth.append(self.headers.get("Authorization"))
        self.send_response(200)
        if self.path == "/with-length":
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD)
            return
        # Streamed without Content-Length: the limit must be enforced while reading.
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(PAYLOAD)

    def log_message(self, *args):
        pass


@pytest.fixture
def file_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.seen_auth = []
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("path", ["/with-length", "/streamed"])
def test_download_attachment_enforces_size_limit_and_leaves_no_partial_file(tmp_path: Path, file_server, path: str) -> None:
    client = OfficialRaceClient("http://127.0.0.1:1", "team-token")
    dest = tmp_path / "q1" / "big.bin"
    url = f"http://127.0.0.1:{file_server.server_address[1]}{path}"

    with pytest.raises(RaceApiError) as exc_info:
        client.download_attachment(url, dest, max_bytes=1000)
    assert exc_info.value.code == ERR_ATTACHMENT_TOO_LARGE
    assert not dest.exists()
    assert not (tmp_path / "q1" / "big.bin.part").exists()


def test_download_attachment_writes_atomically_without_auth_header(tmp_path: Path, file_server) -> None:
    client = OfficialRaceClient("http://127.0.0.1:1", "team-token")
    dest = tmp_path / "q1" / "ok.bin"
    url = f"http://127.0.0.1:{file_server.server_address[1]}/with-length"

    saved = client.download_attachment(url, dest, max_bytes=len(PAYLOAD))
    assert saved == dest
    assert dest.read_bytes() == PAYLOAD
    assert not (tmp_path / "q1" / "ok.bin.part").exists()
    assert file_server.seen_auth == [None], "attachment downloads must not carry the team token"


class _FakeResponse:
    def __init__(self, *, body: Any = None, sse: list[dict[str, Any]] | None = None, session: str | None = None):
        self.headers: dict[str, str] = {}
        if session:
            self.headers["Mcp-Session-Id"] = session
        if sse is not None:
            self.headers["content-type"] = "text/event-stream"
            self.text = "".join(f"event: message\ndata: {json.dumps(m)}\n\n" for m in sse)
            self._body = None
        else:
            self.headers["content-type"] = "application/json"
            self._body = body
            self.text = json.dumps(body) if body is not None else ""

    def raise_for_status(self) -> None:
        return None

    def json(self) -> Any:
        return self._body


def test_mcp_client_initializes_matches_sse_ids_and_raises_on_rpc_error() -> None:
    client = StreamableMCPClient("http://mcp.invalid/mcp", "team-token")
    sent: list[dict[str, Any]] = []

    def fake_post(url, headers=None, json=None, timeout=None):
        sent.append(json)
        method = json.get("method")
        if method == "initialize":
            return _FakeResponse(body={"jsonrpc": "2.0", "id": json["id"], "result": {"protocolVersion": "2024-11-05"}}, session="sess-1")
        if method == "notifications/initialized":
            return _FakeResponse(body=None)
        if method == "tools/call" and json["params"]["name"] == "question_list":
            return _FakeResponse(
                sse=[
                    {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}},
                    {
                        "jsonrpc": "2.0",
                        "id": json["id"],
                        "result": {"structuredContent": {"code": "AD-000000", "data": {"list": [{"id": 1}]}}},
                    },
                ]
            )
        return _FakeResponse(body={"jsonrpc": "2.0", "id": json["id"], "error": {"code": -32602, "message": "unknown tool"}})

    client._http.post = fake_post

    data = client.call_tool("question_list", {})
    assert data == {"list": [{"id": 1}]}
    assert [m.get("method") for m in sent[:3]] == ["initialize", "notifications/initialized", "tools/call"]
    assert "id" not in sent[1], "notifications must not carry an id"

    with pytest.raises(RaceApiError) as exc_info:
        client.call_tool("does_not_exist", {})
    assert exc_info.value.code == "MCP_RPC_ERROR"
    assert "unknown tool" in exc_info.value.message


def test_mcp_client_tolerates_rejected_initialized_notification() -> None:
    import requests as _requests

    client = StreamableMCPClient("http://mcp.invalid/mcp", "team-token")

    class _Rejecting(_FakeResponse):
        def raise_for_status(self) -> None:
            raise _requests.HTTPError("405 Method Not Allowed")

    def fake_post(url, headers=None, json=None, timeout=None):
        method = json.get("method")
        if method == "initialize":
            return _FakeResponse(body={"jsonrpc": "2.0", "id": json["id"], "result": {}}, session="s")
        if method == "notifications/initialized":
            return _Rejecting(body=None)
        return _FakeResponse(body={"jsonrpc": "2.0", "id": json["id"], "result": {"structuredContent": {"code": "AD-000000", "data": [1]}}})

    client._http.post = fake_post
    assert client.call_tool("question_list", {}) == [1]


def test_download_attachment_can_be_aborted_and_leaves_no_partial_file(tmp_path: Path, file_server) -> None:
    from cairn.race.client import ERR_DOWNLOAD_ABORTED

    client = OfficialRaceClient("http://127.0.0.1:1", "team-token")
    dest = tmp_path / "q1" / "abort.bin"
    url = f"http://127.0.0.1:{file_server.server_address[1]}/streamed"
    with pytest.raises(RaceApiError) as exc_info:
        client.download_attachment(url, dest, should_abort=lambda: True)
    assert exc_info.value.code == ERR_DOWNLOAD_ABORTED
    assert not dest.exists()
    assert not (tmp_path / "q1" / "abort.bin.part").exists()

"""Tests for the Worker-side CLI wrappers shipped in worker/deployed-rootfs."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BIN = REPO_ROOT / "worker" / "deployed-rootfs" / "usr" / "local" / "bin"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run_submit(args: list[str], *, stdin: str | None = None, bridge: str, token: str = "proj-token"):
    env = dict(os.environ, CAIRN_BRIDGE_URL=bridge, CAIRN_PROJECT_TOKEN=token, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
    return subprocess.run(
        [sys.executable, str(BIN / "submit-flag"), *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_submit_flag_reports_unreachable_bridge_without_traceback() -> None:
    proc = _run_submit(["flag{x}"], bridge=f"http://127.0.0.1:{_free_port()}")
    assert proc.returncode == 3
    assert "Traceback" not in proc.stderr
    body = json.loads(proc.stdout)
    assert body["ok"] is False and body["submitted"] is False
    assert body["error"] == "bridge unreachable"


class _BridgeHandler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length))
        self.server.received.append((self.headers.get("X-Project-Token"), payload["flag"]))
        body = json.dumps({"ok": True, "is_pass": True, "question_complete": False}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def bridge():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _BridgeHandler)
    srv.received = []
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_submit_flag_reads_flag_with_quotes_from_stdin(bridge) -> None:
    url = f"http://127.0.0.1:{bridge.server_address[1]}"
    flag = "flag{it's \"quoted\" $HOME}"
    proc = _run_submit(["-"], stdin=flag + "\n", bridge=url)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert bridge.received == [("proj-token", flag)]


def test_submit_flag_positional_argument_still_works(bridge) -> None:
    url = f"http://127.0.0.1:{bridge.server_address[1]}"
    proc = _run_submit(["  flag{plain}  "], bridge=url)
    assert proc.returncode == 0
    assert bridge.received == [("proj-token", "flag{plain}")]


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs /bin/sh")
@pytest.mark.parametrize(
    ("args", "expect_unprivileged"),
    [
        (["-sV", "10.0.0.1"], True),
        (["-sC", "-sV", "-p-", "10.0.0.1"], True),
        (["-sCV", "10.0.0.1"], True),
        (["-sT", "10.0.0.1"], True),
        (["-Pn", "-sn", "10.0.0.0/24"], True),
        (["--script", "vuln", "10.0.0.1"], True),
        (["-sS", "10.0.0.1"], False),
        (["-sSV", "10.0.0.1"], False),
        (["-sUV", "--top-ports", "20", "10.0.0.1"], False),
        (["-A", "10.0.0.1"], False),
        (["-O", "10.0.0.1"], False),
        (["-PE", "10.0.0.0/24"], False),
        (["--privileged", "-sV", "10.0.0.1"], False),
    ],
)
def test_nmap_wrapper_only_injects_unprivileged_for_connect_scans(tmp_path: Path, args: list[str], expect_unprivileged: bool) -> None:
    fake = tmp_path / "nmap-real"
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    fake.chmod(0o755)
    proc = subprocess.run(
        ["sh", str(BIN / "nmap"), *args],
        capture_output=True,
        text=True,
        env=dict(os.environ, CAIRN_REAL_NMAP=str(fake)),
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    passed = proc.stdout.splitlines()
    assert ("--unprivileged" in passed) is expect_unprivileged
    assert passed[-len(args):] == args

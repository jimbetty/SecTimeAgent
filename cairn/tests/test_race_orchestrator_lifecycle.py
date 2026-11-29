"""Regression tests for race orchestrator lifecycle, restart, budget, scene-slot and launch handling.

All tests use in-process fakes and a controllable monotonic clock: no network, no model calls.
"""

from __future__ import annotations

import signal
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from cairn.dispatcher.protocol.client import ApiResult
from cairn.race import orchestrator as orch_mod
from cairn.race.client import ERR_SCENE_ABORTED, ERR_SCENE_LIMIT, RaceApiError
from cairn.race.orchestrator import OrchestratorConfig, RaceOrchestrator

REPO_ROOT = Path(__file__).resolve().parents[2]


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeRace:
    def __init__(self, items: list[dict[str, Any]]):
        self.items = items
        self.starts: list[str] = []
        self.stops: list[str] = []
        self.start_errors: dict[str, list[RaceApiError]] = {}
        self.blockers: dict[str, threading.Event] = {}
        self.downloads: list[tuple[str, Path]] = []
        self.on_question_list = None

    def question_list(self, direction: str | None = None) -> list[dict[str, Any]]:
        if self.on_question_list is not None:
            self.on_question_list()
        return [dict(item) for item in self.items]

    def question_info(self, question_id: str) -> dict[str, Any]:
        for item in self.items:
            if str(item["id"]) == str(question_id):
                return dict(item)
        return {}

    def ensure_scene_running(self, question_id: str, *, wait_timeout: float, poll_interval: float, should_abort=None) -> dict[str, Any]:
        self.starts.append(question_id)
        blocker = self.blockers.get(question_id)
        if blocker is not None:
            while not blocker.wait(0.02):
                if should_abort is not None and should_abort():
                    raise RaceApiError(ERR_SCENE_ABORTED, "aborted")
        errors = self.start_errors.get(question_id)
        if errors:
            raise errors.pop(0)
        return {
            "scene_status": 1,
            "scene_addresses": [{"access_ip": "10.0.0.5", "access_port": 8080, "protocol": "http"}],
        }

    def question_stop(self, question_id: str) -> bool:
        self.stops.append(question_id)
        return True

    def download_attachment(self, url: str, dest_path: Path, *, max_bytes: int | None = None, should_abort=None) -> Path:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_text(url, encoding="utf-8")
        self.downloads.append((url, dest_path))
        return dest_path


class FakeCairn:
    def __init__(self):
        self.projects: dict[str, dict[str, str]] = {}
        self.stopped: list[str] = []
        self._seq = 0

    def add_existing(self, pid: str, title: str, status: str) -> None:
        self.projects[pid] = {"title": title, "status": status}

    def create_project(self, *, title: str, origin: str, goal: str, bootstrap_enabled: bool = True, hints=None) -> ApiResult:
        self._seq += 1
        pid = f"p{self._seq}"
        self.projects[pid] = {"title": title, "status": "active"}
        return ApiResult(status_code=201, data={"project": {"id": pid}})

    def add_hint(self, project_id: str, content: str, creator: str = "orchestrator") -> ApiResult:
        return ApiResult(status_code=201, data={})

    def stop_project(self, project_id: str) -> ApiResult:
        self.stopped.append(project_id)
        proj = self.projects.get(project_id)
        if proj is None:
            return ApiResult(status_code=404)
        if proj["status"] == "completed":
            return ApiResult(status_code=409)
        proj["status"] = "stopped"
        return ApiResult(status_code=200, data={})

    def get_project(self, project_id: str):
        return SimpleNamespace(project=SimpleNamespace(status=self.projects[project_id]["status"]))

    def list_projects(self):
        return [SimpleNamespace(id=pid, title=p["title"], status=p["status"]) for pid, p in self.projects.items()]

    def reopen_project(self, project_id: str, description: str, creator: str = "orchestrator") -> ApiResult:
        self.projects[project_id]["status"] = "active"
        return ApiResult(status_code=200, data={})


def item(qid: str, *, has_scene: bool = True, difficulty: int = 2, flags: int = 1, solved: int = 0, score: float = 100) -> dict[str, Any]:
    return {
        "id": qid,
        "name": f"chal-{qid}",
        "direction": "web",
        "score": score,
        "difficulty": difficulty,
        "has_scene": has_scene,
        "total_flag_num": flags,
        "current_user_solved": solved,
        "all_user_solved": 0,
    }


def suspend_reasons(orch: RaceOrchestrator) -> list[str]:
    return [d["reason"] for d in orch.decisions if d["trigger"] == "suspend_or_rotate"]


@pytest.fixture
def clock(monkeypatch) -> FakeClock:
    fake = FakeClock()
    monkeypatch.setattr(orch_mod.time, "monotonic", fake)
    return fake


def make_orch(tmp_path: Path, race: FakeRace, cairn: FakeCairn, **overrides) -> RaceOrchestrator:
    params: dict[str, Any] = {
        "race_base_url": "http://race.invalid",
        "agent_token": "team-token",
        "max_scenes": 2,
        "max_attachments": 2,
        "poll_interval_sec": 0.0,
        "attachments_dir": str(tmp_path / "attachments"),
        "state_file": str(tmp_path / "orch-state.json"),
    }
    params.update(overrides)
    cfg = OrchestratorConfig(**params)
    return RaceOrchestrator(cfg, race_client=race, cairn_client=cairn)


# --- H-01: clean shutdown at end_at / on SIGTERM -----------------------------------------


def test_end_at_stops_running_projects_scenes_and_bridge_bindings(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q1"), item("q2", has_scene=False)])
    cairn = FakeCairn()
    orch = make_orch(tmp_path, race, cairn)

    orch.tick()
    pids = {q.question_id: q.project_id for q in orch.questions.values()}
    assert all(q.status == "running" for q in orch.questions.values())

    orch.config.end_at = "2000-01-01T00:00:00+08:00"
    orch.run(max_ticks=3, embed_bridge=False)

    assert set(cairn.stopped) >= set(pids.values())
    assert all(cairn.projects[pid]["status"] == "stopped" for pid in pids.values())
    assert "q1" in race.stops
    assert all(orch.bridge.get_by_project(pid) is None for pid in pids.values())
    assert all(q.status != "running" for q in orch.questions.values())


def test_run_installs_sigterm_handler_that_requests_clean_stop(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([])
    seen: dict[str, Any] = {}
    race.on_question_list = lambda: seen.setdefault("handler", signal.getsignal(signal.SIGTERM))
    orch = make_orch(tmp_path, race, FakeCairn())
    before = signal.getsignal(signal.SIGTERM)

    orch.run(max_ticks=1, embed_bridge=False)

    handler = seen.get("handler")
    assert callable(handler), "SIGTERM must be handled while the race loop runs (container PID 1 ignores it otherwise)"
    assert signal.getsignal(signal.SIGTERM) == before, "previous SIGTERM handler must be restored after run()"
    orch._stop_event.clear()
    handler(signal.SIGTERM, None)
    assert orch._stop_event.is_set()


# --- H-02: restart reconciliation and state restore ------------------------------------


def test_startup_stops_orphan_race_projects_only(tmp_path: Path, clock: FakeClock) -> None:
    cairn = FakeCairn()
    cairn.add_existing("old_race", "race-q9-Old Web", "active")
    cairn.add_existing("manual", "manual investigation", "active")
    cairn.add_existing("done_race", "race-q8-Done", "completed")
    orch = make_orch(tmp_path, FakeRace([]), cairn)

    orch.tick()

    assert cairn.stopped == ["old_race"]
    assert cairn.projects["manual"]["status"] == "active"
    assert cairn.projects["done_race"]["status"] == "completed"


def test_restart_restores_exhausted_questions_and_counters(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q1")])
    first = make_orch(tmp_path, race, FakeCairn())
    first.tick()
    q = first.questions["q1"]
    q.reopen_count = 2
    q.attempts_runs = 2
    first._suspend_question(q, reason="budget_exceeded")
    assert q.status == "exhausted"

    cairn2 = FakeCairn()
    second = make_orch(tmp_path, race, cairn2)
    second.tick()

    restored = second.questions["q1"]
    assert restored.status == "exhausted"
    assert restored.attempts_runs == 2
    assert restored.reopen_count == 2
    assert cairn2.projects == {}, "an exhausted question must not be relaunched after restart"


def test_crash_mid_run_relaunches_question_and_stops_orphan_project(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q1")])
    cairn = FakeCairn()
    first = make_orch(tmp_path, race, cairn)
    first.tick()
    old_pid = first.questions["q1"].project_id
    assert first.questions["q1"].attempts_runs == 1

    # Simulate a crash: no cleanup, new process starts with the same Cairn server and state file.
    second = make_orch(tmp_path, race, cairn)
    second.tick()

    assert cairn.projects[old_pid]["status"] == "stopped"
    q = second.questions["q1"]
    assert q.status == "running"
    assert q.project_id != old_pid
    assert q.attempts_runs == 2


# --- H-03: budget vs stale timeout ------------------------------------------------------


def test_stale_timeout_does_not_cut_hard_budget_before_first_flag(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q_hard", difficulty=3)])
    orch = make_orch(tmp_path, race, FakeCairn())
    orch.tick()
    q = orch.questions["q_hard"]
    assert q.budget_sec == 1080

    clock.advance(700)
    orch.tick()
    assert suspend_reasons(orch) == [], "hard challenge was suspended by the 600s stale timeout before its 1080s budget"
    assert q.attempts_runs == 1

    clock.advance(381)
    orch.tick()
    reasons = suspend_reasons(orch)
    assert len(reasons) == 1 and reasons[0].startswith("budget_exceeded")


def test_stale_timeout_still_applies_after_a_new_flag(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q_multi", difficulty=3, flags=3)])
    orch = make_orch(tmp_path, race, FakeCairn())
    orch.tick()
    q = orch.questions["q_multi"]

    clock.advance(100)
    binding = orch.bridge.get_by_project(q.project_id)
    binding.current_user_solved = 1
    orch.tick()
    assert q.current_user_solved == 1

    clock.advance(599)
    orch.tick()
    assert suspend_reasons(orch) == []

    clock.advance(2)
    orch.tick()
    reasons = suspend_reasons(orch)
    assert len(reasons) == 1 and reasons[0].startswith("stale_no_new_flag")


def test_competition_dispatch_budget_does_not_undercut_orchestrator_budget() -> None:
    cfg = yaml.safe_load((REPO_ROOT / "config" / "dispatch.competition.example.yaml").read_text(encoding="utf-8"))
    limit = cfg["runtime"].get("project_max_duration")
    defaults = OrchestratorConfig(race_base_url="http://x", agent_token="t")
    four_flag_hard = defaults.base_budget_hard_sec + 3 * defaults.extra_budget_per_flag_sec
    assert limit is None or limit >= four_flag_hard


# --- H-04: AD-162006 is temporary -------------------------------------------------------


def test_scene_cap_error_pauses_scene_launches_then_recovers(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("qA", score=300), item("qB", score=200)])
    race.start_errors = {"qA": [RaceApiError(ERR_SCENE_LIMIT, "scene limit")]}
    orch = make_orch(tmp_path, race, FakeCairn())

    orch.tick()
    assert sorted(race.starts) == ["qA", "qB"]
    assert orch.questions["qA"].status == "pending"
    assert orch.questions["qB"].status == "running"

    clock.advance(30)
    orch.tick()
    assert len(race.starts) == 2, "no new scene launches while the platform reports the scene cap"

    clock.advance(31)
    orch.tick()
    assert len(race.starts) == 3
    assert orch.questions["qA"].status == "running"
    assert orch.questions["qB"].status == "running"
    assert orch.effective_max_scenes == 2


# --- M-01: failed scene start releases the platform scene and backs off -----------------


def test_failed_scene_start_releases_scene_and_backs_off(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q1")])
    race.start_errors = {"q1": [RaceApiError("SCENE_START_TIMEOUT", "not ready")]}
    orch = make_orch(tmp_path, race, FakeCairn())

    orch.tick()
    assert race.stops == ["q1"], "scene must be stopped after a failed start so it does not hold a platform slot"
    assert race.starts == ["q1"], "must not retry immediately in the same tick"

    clock.advance(10)
    orch.tick()
    assert race.starts == ["q1"]

    clock.advance(orch.config.launch_retry_cooldown_sec)
    orch.tick()
    assert race.starts == ["q1", "q1"]
    assert orch.questions["q1"].status == "running"


# --- M-02: launches do not block the control loop ---------------------------------------


def test_slow_scene_start_does_not_block_the_tick(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("slow", score=300), item("other", score=100)])
    race.blockers["slow"] = threading.Event()
    orch = make_orch(tmp_path, race, FakeCairn(), max_scenes=1, launch_inline_wait_sec=0.2)
    try:
        t0 = time.perf_counter()
        orch.tick()
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.5, f"tick blocked for {elapsed:.2f}s while a scene was starting"
        assert orch.questions["slow"].status == "launching"
        # A launching scene holds its slot: the second scene question must wait.
        assert orch.questions["other"].status == "pending"
        assert race.starts == ["slow"]

        race.blockers["slow"].set()
        deadline = time.perf_counter() + 5
        while orch.questions["slow"].status == "launching" and time.perf_counter() < deadline:
            orch.tick()
        assert orch.questions["slow"].status == "running"
        assert orch.questions["slow"].project_id is not None
    finally:
        race.blockers["slow"].set()


def test_shutdown_aborts_in_flight_scene_start_and_releases_it(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("slow")])
    race.blockers["slow"] = threading.Event()
    orch = make_orch(tmp_path, race, FakeCairn(), launch_inline_wait_sec=0.1)
    try:
        t0 = time.perf_counter()
        orch.run(max_ticks=1, embed_bridge=False)
        elapsed = time.perf_counter() - t0
        assert elapsed < 5, f"shutdown waited {elapsed:.2f}s for an in-flight scene start"
        q = orch.questions["slow"]
        assert q.status == "pending"
        assert q.project_id is None
        assert "slow" in race.stops
    finally:
        race.blockers["slow"].set()


# --- M-05: attachment names are confined to the question directory -----------------------


def test_attachment_names_are_sanitized_and_deduplicated(tmp_path: Path, clock: FakeClock) -> None:
    orch = make_orch(tmp_path, FakeRace([]), FakeCairn())
    attachments = [
        {"name": "../../evil.sh", "url": "http://f/1"},
        {"name": "/etc/cron.d/backdoor", "url": "http://f/2"},
        {"name": "..\\..\\win.txt", "url": "http://f/3"},
        {"name": "dup.bin", "url": "http://f/4"},
        {"name": "dup.bin", "url": "http://f/5"},
        {"name": "", "url": "http://f/6"},
        {"name": "no-url.bin"},
    ]
    described = orch._download_attachments("../q1", attachments)

    root = (tmp_path / "attachments").resolve()
    saved = [path.resolve() for _, path in orch.race.downloads]
    assert all(root in path.parents for path in saved)
    assert sorted(p.name for p in saved) == sorted(["evil.sh", "backdoor", "win.txt", "dup.bin", "4-dup.bin", "attachment-5.bin"])
    assert {p.parent.name for p in saved} == {"_q1"}
    assert len(described) == 6


def test_attachment_download_skipped_when_disk_is_low(tmp_path: Path, clock: FakeClock, monkeypatch) -> None:
    orch = make_orch(tmp_path, FakeRace([]), FakeCairn())
    monkeypatch.setattr(orch_mod.shutil, "disk_usage", lambda _p: SimpleNamespace(total=100, used=100, free=1024))
    described = orch._download_attachments("q1", [{"name": "big.pcap", "url": "http://f/big"}])
    assert orch.race.downloads == []
    assert "not downloaded" in described[0]


# --- stop_project results are checked ----------------------------------------------------


def test_stop_project_failures_are_logged_but_409_is_expected(tmp_path: Path, clock: FakeClock, caplog) -> None:
    cairn = FakeCairn()
    cairn.add_existing("done", "race-q1-x", "completed")
    cairn.add_existing("broken", "race-q2-y", "active")
    cairn.stop_project = lambda pid: ApiResult(status_code=409 if pid == "done" else 500)
    orch = make_orch(tmp_path, FakeRace([]), cairn)

    with caplog.at_level("DEBUG", logger="cairn.race.orchestrator"):
        orch._stop_project("done")
        orch._stop_project("broken")

    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING" and "stop_project failed" in r.getMessage()]
    assert warnings == ["stop_project failed project=broken status=500"]


# --- a failure while finishing a launch never strands the question in "launching" --------


def test_malformed_create_project_response_does_not_strand_launch(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q1")])
    cairn = FakeCairn()
    cairn.create_project = lambda **kwargs: ApiResult(status_code=201, data={"unexpected": True})
    orch = make_orch(tmp_path, race, cairn)

    orch.tick()

    q = orch.questions["q1"]
    assert q.status == "pending"
    assert q.next_retry_at > clock.now
    assert "q1" in race.stops, "the started scene must be released"
    assert orch.bridge.snapshot()["active_bindings"] == []
    assert orch._active_counts() == (0, 0), "a stranded launch would hold its slot forever"


def test_exception_after_project_creation_stops_that_project(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q1")])
    cairn = FakeCairn()

    def boom(*args, **kwargs):
        raise RuntimeError("hint store exploded")

    cairn.add_hint = boom
    orch = make_orch(tmp_path, race, cairn)

    orch.tick()

    q = orch.questions["q1"]
    assert q.status == "pending"
    assert q.project_id is None
    assert cairn.projects["p1"]["status"] == "stopped", "the half-launched project must not be left running"
    assert orch.bridge.get_by_project("p1") is None
    assert "q1" in race.stops

    clock.advance(orch.config.launch_retry_cooldown_sec + 1)
    cairn.add_hint = lambda *a, **k: ApiResult(status_code=201, data={})
    orch.tick()
    assert q.status == "running"

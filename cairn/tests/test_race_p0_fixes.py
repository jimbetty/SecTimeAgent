"""Regression tests for race orchestrator lifecycle, restart, budget and scene-slot handling.

All tests use in-process fakes and a controllable monotonic clock: no network, no model calls.
"""

from __future__ import annotations

import signal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from cairn.dispatcher.protocol.client import ApiResult
from cairn.race import orchestrator as orch_mod
from cairn.race.client import ERR_SCENE_LIMIT, RaceApiError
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
        self.start_errors: list[RaceApiError] = []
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

    def ensure_scene_running(self, question_id: str, *, wait_timeout: float, poll_interval: float) -> dict[str, Any]:
        self.starts.append(question_id)
        if self.start_errors:
            raise self.start_errors.pop(0)
        return {
            "scene_status": 1,
            "scene_addresses": [{"access_ip": "10.0.0.5", "access_port": 8080, "protocol": "http"}],
        }

    def question_stop(self, question_id: str) -> bool:
        self.stops.append(question_id)
        return True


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
    cfg = OrchestratorConfig(
        race_base_url="http://race.invalid",
        agent_token="team-token",
        max_scenes=2,
        max_attachments=2,
        poll_interval_sec=0.0,
        attachments_dir=str(tmp_path / "attachments"),
        state_file=str(tmp_path / "orch-state.json"),
        **overrides,
    )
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
    race.start_errors = [RaceApiError(ERR_SCENE_LIMIT, "scene limit")]
    orch = make_orch(tmp_path, race, FakeCairn())

    orch.tick()
    assert race.starts == ["qA"], "no further scene launches while the platform reports the scene cap"

    clock.advance(30)
    orch.tick()
    assert race.starts == ["qA"]

    clock.advance(31)
    orch.tick()
    assert orch.questions["qA"].status == "running"
    assert orch.questions["qB"].status == "running"
    assert orch.effective_max_scenes == 2


# --- M-01: failed scene start releases the platform scene and backs off -----------------


def test_failed_scene_start_releases_scene_and_backs_off(tmp_path: Path, clock: FakeClock) -> None:
    race = FakeRace([item("q1")])
    race.start_errors = [RaceApiError("SCENE_START_TIMEOUT", "not ready")]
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

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shutil
import signal
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import wait as futures_wait
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import uvicorn

from cairn.dispatcher.protocol.client import CairnClient
from cairn.race.bridge import RaceBridgeState, create_bridge_app
from cairn.race.client import (
    ERR_SCENE_ABORTED,
    ERR_SCENE_LIMIT,
    OfficialRaceClient,
    RaceApiError,
    is_question_complete,
)

LOG = logging.getLogger("cairn.race.orchestrator")

RACE_PROJECT_PREFIX = "race-"
MAX_RECONCILE_ATTEMPTS = 5


@dataclass
class OrchestratorConfig:
    race_base_url: str
    agent_token: str
    cairn_url: str = "http://127.0.0.1:8000"
    cairn_admin_token: str | None = None
    bridge_host: str = "127.0.0.1"
    bridge_port: int = 8098
    max_scenes: int = 2
    max_attachments: int = 2
    poll_interval_sec: float = 30.0
    tick_interval_sec: float = 3.0
    scene_wait_timeout_sec: float = 120.0
    scene_poll_interval_sec: float = 3.0
    base_budget_easy_sec: int = 480
    base_budget_medium_sec: int = 720
    base_budget_hard_sec: int = 1080
    extra_budget_per_flag_sec: int = 360
    # Time since the last NEW flag of the current run. Only applies once that run has found a flag;
    # before the first flag the difficulty budget (base_budget_*_sec) is the only limit.
    stale_timeout_sec: int = 600
    max_reopens: int = 3
    # AD-162006 (platform scene cap) pauses new scene launches for this long, then the
    # configured max_scenes is restored. The platform often frees a stopped scene asynchronously.
    scene_cap_cooldown_sec: float = 60.0
    # After a failed scene start / project creation the question waits this long before retrying.
    launch_retry_cooldown_sec: float = 120.0
    # Launches (scene start-up, attachment downloads) run in a thread pool; a tick waits at most
    # this long for them so fast launches complete in the same tick without stalling the loop.
    launch_inline_wait_sec: float = 2.0
    max_attachment_bytes: int = 2 * 1024 ** 3
    disk_min_free_gb: float = 4.0
    attachments_dir: str = "/tmp/cairn-attachments"
    state_file: str = "runtime/race-orchestrator-state.json"
    # A state file older than this (by its heartbeat) is ignored on startup, so a rehearsal's
    # state never leaks into the real race.
    state_restore_max_age_sec: float = 3600.0
    start_at: str | None = None  # ISO-8601 e.g. 2026-01-01T08:30:00+08:00
    end_at: str | None = None    # ISO-8601 e.g. 2026-01-01T12:30:00+08:00


@dataclass
class TrackedQuestion:
    question_id: str
    name: str
    direction: str
    score: float
    difficulty: int  # 1=easy, 2=medium, 3=hard (0/unknown -> treated as 2)
    has_scene: bool
    total_flag_num: int
    current_user_solved: int
    all_user_solved: int = 0
    desc: str = ""
    attachments: list[dict[str, Any]] = field(default_factory=list)
    scene_addresses: list[dict[str, Any]] = field(default_factory=list)
    status: str = "pending"  # pending | launching | running | solved | revisit | exhausted
    project_id: str | None = None
    started_at: float | None = None
    started_wall_at: float | None = None
    last_progress_at: float | None = None
    last_progress_wall_at: float | None = None
    cumulative_active_sec: float = 0.0
    last_stop_reason: str | None = None
    budget_sec: int = 720
    reopen_count: int = 0
    attempts_runs: int = 0
    solved_at_launch: int = 0
    next_retry_at: float = 0.0

    def priority_key(self) -> tuple[int, int, float, int, str]:
        # Pure attachment challenges (has_scene=False -> 0) and difficulty=1 run first
        # to lock Top-50 / First-Blood bonuses before long hard scenes.
        diff_rank = self.difficulty if self.difficulty in (1, 2, 3) else 2
        return (1 if self.has_scene else 0, diff_rank, -float(self.score), int(self.all_user_solved), self.question_id)


_UNSAFE_PATH_CHARS = re.compile(r"[^A-Za-z0-9._-]")


def _safe_path_component(value: Any, fallback: str) -> str:
    cleaned = _UNSAFE_PATH_CHARS.sub("_", str(value or "")).strip(".")
    return cleaned[:120] or fallback


def _safe_attachment_name(raw: Any, index: int) -> str:
    """Reduce a platform-supplied attachment name to a plain file name inside the question dir."""
    name = Path(str(raw or "").replace("\\", "/").replace("\x00", "")).name.strip()
    if name in ("", ".", ".."):
        name = f"attachment-{index}.bin"
    return name[:200]


def _format_addresses(addresses: list[dict[str, Any]]) -> str:
    if not addresses:
        return "(none)"
    parts = [
        f"{str(addr.get('protocol') or 'tcp').lower()}://{addr.get('access_ip') or ''}:{addr.get('access_port')}"
        for addr in addresses
    ]
    return ", ".join(parts)


class RaceOrchestrator:
    """Official AI-Race master controller:
    - Scheduled auto-start (08:30) and clean hard-stop (12:30)
    - Periodic phased challenge polling (question_list)
    - Dual-pool concurrency (2 scene slots + 2 attachment slots, temporary back-off on AD-162006)
    - Restart-safe: stops orphan race projects and restores per-question state on startup
    - Difficulty/score/rank priority queue + late-game revisit queue
    - Authoritative multi-flag completion & automatic Cairn /reopen on premature complete
    - Zero-token-leak submission bridge
    """

    def __init__(
        self,
        config: OrchestratorConfig,
        *,
        race_client: OfficialRaceClient | None = None,
        cairn_client: CairnClient | None = None,
        bridge_state: RaceBridgeState | None = None,
    ):
        self.config = config
        self.race = race_client or OfficialRaceClient(config.race_base_url, config.agent_token)
        self.cairn = cairn_client or CairnClient(config.cairn_url, admin_token=config.cairn_admin_token)
        self.bridge = bridge_state or RaceBridgeState(self.race)
        self.questions: dict[str, TrackedQuestion] = {}
        self.decisions: list[dict[str, Any]] = []
        self._decision_seq = 0
        self.effective_max_scenes = max(1, int(config.max_scenes))
        self._scene_cap_until = 0.0
        self._last_poll_at = 0.0
        self._has_polled = False
        self._last_disk_check_at = 0.0
        self._stop_event = threading.Event()
        self._bridge_server: uvicorn.Server | None = None
        self._bridge_thread: threading.Thread | None = None
        self._reconciled = False
        self._reconcile_attempts = 0
        self._launch_pool: ThreadPoolExecutor | None = None
        self._launches: dict[str, Future] = {}
        self._launch_prev_status: dict[str, str] = {}
        self._restored: dict[str, dict[str, Any]] = self._load_state()

    @property
    def bridge_url(self) -> str:
        return f"http://{self.config.bridge_host}:{self.config.bridge_port}"

    def start_embedded_bridge(self) -> None:
        if self._bridge_thread is not None and self._bridge_thread.is_alive():
            return
        app = create_bridge_app(self.bridge, admin_token=self.config.cairn_admin_token)
        uv_cfg = uvicorn.Config(
            app,
            host=self.config.bridge_host,
            port=self.config.bridge_port,
            log_level="warning",
        )
        self._bridge_server = uvicorn.Server(uv_cfg)
        self._bridge_thread = threading.Thread(target=self._bridge_server.run, daemon=True)
        self._bridge_thread.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if getattr(self._bridge_server, "started", False):
                LOG.info("embedded race bridge listening on %s", self.bridge_url)
                return
            time.sleep(0.1)

    def stop_embedded_bridge(self) -> None:
        if self._bridge_server is not None:
            self._bridge_server.should_exit = True
        if self._bridge_thread is not None:
            self._bridge_thread.join(timeout=5.0)

    def _record_decision(
        self,
        *,
        trigger: str,
        to_qid: str | None,
        reason: str,
        outcome: str,
        from_qid: str | None = None,
        budget_sec: int | None = None,
    ) -> None:
        self._decision_seq += 1
        self.decisions.append(
            {
                "decision_id": f"dec_{self._decision_seq:04d}",
                "ts": round(time.time(), 3),
                "trigger": trigger,
                "from_qid": from_qid,
                "to_qid": to_qid,
                "reason": reason,
                "budget_sec": budget_sec,
                "outcome": outcome,
            }
        )
        if len(self.decisions) > 120:
            self.decisions = self.decisions[-120:]

    def _compute_budget(self, difficulty: int, total_flag_num: int) -> int:
        if difficulty == 1:
            base = self.config.base_budget_easy_sec
        elif difficulty == 3:
            base = self.config.base_budget_hard_sec
        else:
            base = self.config.base_budget_medium_sec
        extra = max(0, int(total_flag_num) - 1) * self.config.extra_budget_per_flag_sec
        return base + extra

    def poll_questions(self) -> int:
        """Fetch question_list and merge any newly phased-in challenges."""
        try:
            items = self.race.question_list()
        except RaceApiError as exc:
            LOG.warning("question_list failed code=%s message=%s", exc.code, exc.message)
            return 0
        added = 0
        for item in items:
            qid = str(item["id"])
            solved_now = int(item.get("current_user_solved") or 0)
            total_now = int(item.get("total_flag_num") or 1)
            complete_now = is_question_complete(item)

            existing = self.questions.get(qid)
            if existing is not None:
                if solved_now > existing.current_user_solved:
                    existing.current_user_solved = solved_now
                    existing.last_progress_at = time.monotonic()
                existing.total_flag_num = total_now
                existing.all_user_solved = int(item.get("all_user_solved") or existing.all_user_solved)
                if complete_now and existing.status != "solved":
                    self._finalize_solved(existing)
                continue

            # Fetch detailed metadata (desc, difficulty, attachments) once on discovery
            detail: dict[str, Any] = {}
            try:
                detail = self.race.question_info(qid)
            except RaceApiError as exc:
                LOG.warning("question_info failed on discovery qid=%s code=%s", qid, exc.code)

            difficulty = int(detail.get("difficulty") or item.get("difficulty") or 2)
            has_scene = bool(item.get("has_scene"))
            attachments = list(detail.get("attachment") or item.get("attachment") or [])
            desc = str(detail.get("desc") or "")
            q = TrackedQuestion(
                question_id=qid,
                name=str(item.get("name") or detail.get("name") or qid),
                direction=str(item.get("direction") or detail.get("direction") or "unknown"),
                score=float(item.get("score") or detail.get("score") or 0),
                difficulty=difficulty,
                has_scene=has_scene,
                total_flag_num=total_now,
                current_user_solved=solved_now,
                all_user_solved=int(item.get("all_user_solved") or 0),
                desc=desc,
                attachments=attachments,
                status="solved" if complete_now else "pending",
                budget_sec=self._compute_budget(difficulty, total_now),
            )
            saved = self._restored.pop(qid, None)
            if saved is not None and not complete_now:
                self._apply_restored(q, saved)
            self.questions[qid] = q
            added += 1
            LOG.info(
                "discovered challenge qid=%s name=%s dir=%s diff=%s score=%s flags=%s/%s has_scene=%s",
                q.question_id,
                q.name,
                q.direction,
                q.difficulty,
                q.score,
                q.current_user_solved,
                q.total_flag_num,
                q.has_scene,
            )
        self._save_state()
        return added

    def _active_counts(self) -> tuple[int, int]:
        active = ("running", "launching")
        scenes = sum(1 for q in self.questions.values() if q.status in active and q.has_scene)
        attachments = sum(1 for q in self.questions.values() if q.status in active and not q.has_scene)
        return scenes, attachments

    def _scene_launch_paused(self) -> bool:
        return time.monotonic() < self._scene_cap_until

    def _dispatch_pending(self) -> int:
        """Start launches for pending/revisit questions without blocking the control loop.

        Scene start-up and attachment downloads run in a small thread pool; questions sit in the
        "launching" state (counted against their pool) until the result is reaped. A short inline
        wait keeps fast launches within the same tick, while slow scenes no longer stall budget
        checks, the multi-flag gate or end_at handling for up to scene_wait_timeout_sec.
        """
        if self._scene_cap_until and not self._scene_launch_paused():
            self._scene_cap_until = 0.0
            restored = max(1, int(self.config.max_scenes))
            if self.effective_max_scenes != restored:
                LOG.info("scene cap cooldown over; restoring effective_max_scenes=%s", restored)
            self.effective_max_scenes = restored
        self._reap_launches()
        submitted: list[Future] = []
        for pool_status in ("pending", "revisit"):
            candidates = [q for q in self.questions.values() if q.status == pool_status]
            candidates.sort(key=lambda q: q.priority_key())
            for q in candidates:
                if q.status != pool_status or time.monotonic() < q.next_retry_at:
                    continue
                active_scenes, active_att = self._active_counts()
                if q.has_scene:
                    if self._scene_launch_paused() or active_scenes >= self.effective_max_scenes:
                        continue
                elif active_att >= self.config.max_attachments:
                    continue
                submitted.append(self._begin_launch(q, pool_status))
        if submitted and self.config.launch_inline_wait_sec > 0:
            futures_wait(submitted, timeout=self.config.launch_inline_wait_sec)
        self._reap_launches()
        return len(submitted)

    def _begin_launch(self, q: TrackedQuestion, pool_status: str) -> Future:
        if self._launch_pool is None:
            self._launch_pool = ThreadPoolExecutor(
                max_workers=max(2, int(self.config.max_scenes) + int(self.config.max_attachments)),
                thread_name_prefix="race-launch",
            )
        q.status = "launching"
        self._launch_prev_status[q.question_id] = pool_status
        fut = self._launch_pool.submit(
            self._prepare_launch,
            q.question_id,
            q.has_scene,
            [dict(att) for att in q.attachments],
        )
        self._launches[q.question_id] = fut
        return fut

    def _prepare_launch(
        self,
        question_id: str,
        has_scene: bool,
        attachments: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Blocking platform I/O for one launch. Runs in the launch pool and touches no shared state."""
        addresses: list[dict[str, Any]] = []
        if has_scene:
            inst = self.race.ensure_scene_running(
                question_id,
                wait_timeout=self.config.scene_wait_timeout_sec,
                poll_interval=self.config.scene_poll_interval_sec,
                should_abort=self._stop_event.is_set,
            )
            addresses = list(inst.get("scene_addresses") or [])
        return addresses, self._download_attachments(question_id, attachments)

    def _download_attachments(self, question_id: str, attachments: list[dict[str, Any]]) -> list[str]:
        if not attachments:
            return []
        att_dir = Path(self.config.attachments_dir) / _safe_path_component(question_id, "question")
        described: list[str] = []
        used: set[str] = set()
        for idx, att in enumerate(attachments):
            url = str(att.get("url") or "").strip()
            if not url:
                continue
            if self._stop_event.is_set():
                break
            fname = _safe_attachment_name(att.get("name"), idx)
            if fname in used:
                fname = f"{idx}-{fname}"
            used.add(fname)
            try:
                att_dir.mkdir(parents=True, exist_ok=True)
                free_gb = shutil.disk_usage(att_dir).free / (1024 ** 3)
                if free_gb < self.config.disk_min_free_gb:
                    LOG.warning(
                        "skipping attachment download qid=%s file=%s: only %.2f GB free (threshold %.1f GB)",
                        question_id,
                        fname,
                        free_gb,
                        self.config.disk_min_free_gb,
                    )
                    described.append(f"{fname} (url={url}; not downloaded: low disk space)")
                    continue
                saved = self.race.download_attachment(
                    url,
                    att_dir / fname,
                    max_bytes=self.config.max_attachment_bytes,
                    should_abort=self._stop_event.is_set,
                )
                described.append(f"{fname} (url={url}, local={saved})")
            except Exception as exc:
                LOG.warning("attachment download failed qid=%s url=%s err=%s", question_id, url, exc)
                described.append(f"{fname} (url={url})")
        return described

    def _reap_launches(self) -> None:
        for qid, fut in list(self._launches.items()):
            if not fut.done():
                continue
            self._launches.pop(qid, None)
            prev_status = self._launch_prev_status.pop(qid, "pending")
            q = self.questions.get(qid)
            if q is None:
                continue
            if q.status != "launching":
                # Finalized (e.g. solved) while the launch was in flight: release what it started.
                if q.has_scene and q.status != "running":
                    self._safe_stop_scene(qid)
                continue
            try:
                try:
                    addresses, local_attachments = fut.result()
                except RaceApiError as exc:
                    self._handle_launch_error(q, exc, prev_status)
                    continue
                except Exception as exc:
                    self._handle_launch_error(q, RaceApiError("LAUNCH_ERROR", str(exc)), prev_status)
                    continue
                self._complete_launch(q, addresses, local_attachments, prev_status)
            except Exception:
                # The future is already gone from _launches: never leave the question stuck in
                # "launching" (it would hold its slot forever and never be retried).
                LOG.exception("finishing launch failed qid=%s; releasing and backing off", qid)
                self._abandon_launch(q, prev_status)

    def _abandon_launch(self, q: TrackedQuestion, prev_status: str) -> None:
        if q.project_id and q.status != "running":
            self._step(True, f"stop project {q.project_id}", lambda pid=q.project_id: self._stop_project(pid))
            self.bridge.unregister_project(q.project_id)
            q.project_id = None
        if q.has_scene and q.status != "running":
            self._step(True, f"stop scene {q.question_id}", lambda: self._safe_stop_scene(q.question_id))
        if q.status == "launching":
            q.status = prev_status
        q.next_retry_at = time.monotonic() + self.config.launch_retry_cooldown_sec

    def _handle_launch_error(self, q: TrackedQuestion, exc: RaceApiError, prev_status: str) -> None:
        if exc.code == ERR_SCENE_LIMIT:
            # Temporary: the platform frees stopped scenes asynchronously. Pause new scene
            # launches for a cooldown, then _dispatch_pending restores config.max_scenes.
            q.status = prev_status
            active_scenes, _ = self._active_counts()
            self.effective_max_scenes = max(1, active_scenes)
            self._scene_cap_until = time.monotonic() + self.config.scene_cap_cooldown_sec
            LOG.warning(
                "platform returned %s (scene cap reached); pausing new scene launches for %.0fs "
                "(effective_max_scenes=%s until cooldown ends)",
                ERR_SCENE_LIMIT,
                self.config.scene_cap_cooldown_sec,
                self.effective_max_scenes,
            )
            return
        if exc.code == ERR_SCENE_ABORTED:
            q.status = prev_status
            if q.has_scene:
                self._safe_stop_scene(q.question_id)
            return
        LOG.warning("failed to launch qid=%s code=%s msg=%s", q.question_id, exc.code, exc.message)
        # question_start may already have succeeded: release the scene so it does not hold a
        # platform slot, and back off instead of retrying immediately.
        if q.has_scene:
            self._safe_stop_scene(q.question_id)
        q.next_retry_at = time.monotonic() + self.config.launch_retry_cooldown_sec
        q.status = "revisit"

    def _complete_launch(
        self,
        q: TrackedQuestion,
        addresses: list[dict[str, Any]],
        local_attachments: list[str],
        prev_status: str,
    ) -> bool:
        if q.has_scene:
            q.scene_addresses = addresses

        # Pre-mint and activate ephemeral submit token BEFORE create_project so even an immediate
        # bootstrap worker sees CAIRN_BRIDGE_URL & CAIRN_PROJECT_TOKEN atomically (zero race).
        pre_binding = self.bridge.pre_register_token(
            q.question_id,
            total_flag_num=q.total_flag_num,
            current_user_solved=q.current_user_solved,
        )
        submit_instructions = (
            f"Submission Bridge: CAIRN_BRIDGE_URL={self.bridge_url} "
            f"CAIRN_PROJECT_TOKEN={pre_binding.token}\n"
            f"Run: CAIRN_BRIDGE_URL={self.bridge_url} CAIRN_PROJECT_TOKEN={pre_binding.token} submit-flag '<flag>'\n"
            f"Check progress: CAIRN_BRIDGE_URL={self.bridge_url} CAIRN_PROJECT_TOKEN={pre_binding.token} submit-flag --progress\n"
            "Do NOT attempt to call external APIs directly or stop the scene yourself; the orchestrator manages scenes."
        )
        target_text = _format_addresses(addresses) if q.has_scene else "Offline attachment challenge (no remote target)"
        origin = (
            f"Challenge ID: {q.question_id} | Name: {q.name} | Direction: {q.direction} | "
            f"Difficulty: {q.difficulty} | Score: {q.score}\n"
            f"Authorized Targets (ONLY scan these): {target_text}\n"
            f"Attachments: {'; '.join(local_attachments) if local_attachments else 'none'}\n"
            f"{submit_instructions}\n"
            f"Description:\n{q.desc}"
        )
        goal = (
            f"Find and submit ALL {q.total_flag_num} flag(s) for challenge {q.question_id} ({q.name}). "
            f"Current solved progress: {q.current_user_solved}/{q.total_flag_num}. "
            "Submit EACH flag immediately via `submit-flag <flag>` upon discovery. "
            "Do NOT output `complete` until `submit-flag` confirms `question_complete: true`."
        )
        resp = self.cairn.create_project(
            title=f"{RACE_PROJECT_PREFIX}{q.question_id}-{q.name}",
            origin=origin,
            goal=goal,
            bootstrap_enabled=True,
        )
        if not resp.ok or not isinstance(resp.data, dict):
            LOG.warning("cairn create_project failed qid=%s status=%s", q.question_id, resp.status_code)
            self.bridge.unregister_token(pre_binding.token)
            if q.has_scene:
                self._safe_stop_scene(q.question_id)
            q.next_retry_at = time.monotonic() + self.config.launch_retry_cooldown_sec
            q.status = prev_status
            return False

        try:
            pid = resp.data["project"]["id"]
        except (KeyError, TypeError):
            self.bridge.unregister_token(pre_binding.token)
            raise
        # Record the project immediately so _abandon_launch can stop it if a later step fails.
        q.project_id = pid
        self.bridge.register_project(
            pid,
            q.question_id,
            total_flag_num=q.total_flag_num,
            current_user_solved=q.current_user_solved,
            token=pre_binding.token,
        )
        self.cairn.add_hint(pid, submit_instructions, creator="race_orchestrator")

        now = time.monotonic()
        wall_now = time.time()
        q.project_id = pid
        q.status = "running"
        q.started_at = now
        q.started_wall_at = wall_now
        q.last_progress_at = now
        q.last_progress_wall_at = wall_now
        q.last_stop_reason = None
        q.solved_at_launch = q.current_user_solved
        q.next_retry_at = 0.0
        q.attempts_runs += 1
        self._record_decision(
            trigger="priority_dispatch",
            to_qid=q.question_id,
            reason=f"priority(scene={q.has_scene}, diff={q.difficulty}, score={q.score}, attempt=#{q.attempts_runs})",
            budget_sec=q.budget_sec,
            outcome="launched",
        )
        LOG.info(
            "launched challenge qid=%s project=%s has_scene=%s flags=%s/%s budget=%ss",
            q.question_id,
            pid,
            q.has_scene,
            q.current_user_solved,
            q.total_flag_num,
            q.budget_sec,
        )
        self._save_state()
        return True

    def _monitor_running(self) -> None:
        now = time.monotonic()
        for q in list(self.questions.values()):
            if q.status != "running" or not q.project_id:
                continue

            pid = q.project_id
            binding = self.bridge.get_by_project(pid)
            if binding is not None:
                if binding.current_user_solved > q.current_user_solved:
                    q.current_user_solved = binding.current_user_solved
                    q.last_progress_at = now
                q.total_flag_num = binding.total_flag_num
                if binding.question_complete:
                    LOG.info("bridge confirmed ALL flags solved qid=%s project=%s (%s/%s)", q.question_id, pid, q.current_user_solved, q.total_flag_num)
                    self._finalize_solved(q)
                    continue

            try:
                detail = self.cairn.get_project(pid)
            except Exception as exc:
                LOG.warning("failed to inspect project=%s err=%s", pid, exc)
                continue

            pstatus = detail.project.status
            if pstatus == "completed":
                # Authoritative multi-flag completion gate!
                try:
                    info = self.race.question_info(q.question_id)
                    q.current_user_solved = int(info.get("current_user_solved") or q.current_user_solved)
                    q.total_flag_num = int(info.get("total_flag_num") or q.total_flag_num)
                    complete_auth = is_question_complete(info)
                except RaceApiError as exc:
                    LOG.warning("authoritative question_info failed qid=%s code=%s", q.question_id, exc.code)
                    complete_auth = q.total_flag_num > 0 and q.current_user_solved >= q.total_flag_num

                if complete_auth:
                    self._finalize_solved(q)
                    continue

                # Premature complete on multi-flag (or zero-flag) challenge -> auto /reopen!
                remaining = max(1, q.total_flag_num - q.current_user_solved)
                if q.reopen_count < self.config.max_reopens:
                    q.reopen_count += 1
                    feedback = (
                        f"[MULTI_FLAG_GATE] Project prematurely marked completed, but authoritative platform progress "
                        f"is {q.current_user_solved}/{q.total_flag_num} ({remaining} flag(s) still unsolved). "
                        "Do NOT stop or close existing footholds. Inspect existing facts/sessions and find the remaining flags."
                    )
                    reopen = self.cairn.reopen_project(pid, feedback, creator="race_orchestrator")
                    if reopen.ok:
                        self._record_decision(
                            trigger="multi_flag_gate",
                            from_qid=q.question_id,
                            to_qid=q.question_id,
                            reason=f"premature complete ({q.current_user_solved}/{q.total_flag_num}), reopen #{q.reopen_count}",
                            budget_sec=q.budget_sec,
                            outcome="reopened",
                        )
                        self._save_state()
                        LOG.warning(
                            "reopened premature completion qid=%s project=%s progress=%s/%s reopen=%s/%s",
                            q.question_id,
                            pid,
                            q.current_user_solved,
                            q.total_flag_num,
                            q.reopen_count,
                            self.config.max_reopens,
                        )
                        continue
                LOG.warning("max reopens reached qid=%s project=%s -> suspending to revisit", q.question_id, pid)
                self._suspend_question(q, reason="max_reopens_reached")
                continue

            if pstatus == "stopped":
                self._suspend_question(q, reason="project_stopped_externally")
                continue

            # Check total budget and stale-since-last-flag timeout. The stale timeout only applies once
            # this run has produced a new flag; before that the difficulty budget is the only limit
            # (otherwise a 600s stale timeout silently caps 720s/1080s medium/hard budgets).
            elapsed_total = now - (q.started_at or now)
            elapsed_stale = now - (q.last_progress_at or q.started_at or now)
            found_flag_this_run = q.current_user_solved > q.solved_at_launch
            if elapsed_total >= q.budget_sec:
                self._suspend_question(q, reason=f"budget_exceeded({int(elapsed_total)}s/{q.budget_sec}s)")
            elif found_flag_this_run and elapsed_stale >= self.config.stale_timeout_sec:
                self._suspend_question(q, reason=f"stale_no_new_flag({int(elapsed_stale)}s)")

    def _finalize_solved(self, q: TrackedQuestion) -> None:
        if q.started_at is not None:
            q.cumulative_active_sec = round(q.cumulative_active_sec + max(0.0, time.monotonic() - q.started_at), 1)
        if q.project_id:
            self._stop_project(q.project_id)
            self.bridge.unregister_project(q.project_id)
        if q.has_scene:
            self._safe_stop_scene(q.question_id)
        q.started_at = None
        q.started_wall_at = None
        q.last_stop_reason = "all_flags_solved"
        q.status = "solved"
        self._record_decision(
            trigger="completion_verified",
            from_qid=q.question_id,
            to_qid=None,
            reason=f"all flags solved ({q.current_user_solved}/{q.total_flag_num}), released slot",
            budget_sec=q.budget_sec,
            outcome="completed",
        )
        LOG.info(
            "SOLVED qid=%s name=%s flags=%s/%s score=%s",
            q.question_id,
            q.name,
            q.current_user_solved,
            q.total_flag_num,
            q.score,
        )
        self._save_state()

    def _stop_project(self, project_id: str) -> None:
        res = self.cairn.stop_project(project_id)
        status = getattr(res, "status_code", None)
        if status is None or 200 <= status < 300:
            return
        if status == 409:
            LOG.debug("project=%s already completed; stop not needed", project_id)
        else:
            LOG.warning("stop_project failed project=%s status=%s", project_id, status)

    @staticmethod
    def _step(best_effort: bool, what: str, fn) -> None:
        if not best_effort:
            fn()
            return
        try:
            fn()
        except Exception as exc:
            LOG.warning("%s failed during shutdown: %s", what, exc)

    def _suspend_question(self, q: TrackedQuestion, *, reason: str, best_effort: bool = False) -> None:
        if q.started_at is not None:
            q.cumulative_active_sec = round(q.cumulative_active_sec + max(0.0, time.monotonic() - q.started_at), 1)
        LOG.warning(
            "suspending qid=%s project=%s reason=%s partial_progress=%s/%s",
            q.question_id,
            q.project_id,
            reason,
            q.current_user_solved,
            q.total_flag_num,
        )
        pid = q.project_id
        if pid:
            self._step(best_effort, f"stop project {pid}", lambda: self._stop_project(pid))
            self.bridge.unregister_project(pid)
        if q.has_scene:
            self._step(best_effort, f"stop scene {q.question_id}", lambda: self._safe_stop_scene(q.question_id))
        q.project_id = None
        q.started_at = None
        q.started_wall_at = None
        q.last_progress_at = None
        q.last_stop_reason = reason
        q.status = "revisit" if q.attempts_runs < 2 else "exhausted"
        self._record_decision(
            trigger="suspend_or_rotate",
            from_qid=q.question_id,
            to_qid=None,
            reason=reason,
            budget_sec=q.budget_sec,
            outcome=q.status,
        )
        self._save_state()

    def _shutdown_all(self, reason: str) -> None:
        """Stop every running challenge: Cairn project, bridge binding and platform scene.

        Without this, end_at / SIGTERM only left the loop while Workers kept burning model quota
        and scenes stayed up until the dispatcher's own project_max_duration fired.
        """
        # Abort in-flight scene start-ups (ensure_scene_running polls should_abort) and release them.
        self._stop_event.set()
        if self._launches:
            futures_wait(list(self._launches.values()), timeout=self.config.scene_poll_interval_sec * 2 + 10.0)
        for qid in list(self._launches):
            self._launches.pop(qid, None)
            prev_status = self._launch_prev_status.pop(qid, "pending")
            q = self.questions.get(qid)
            if q is None or q.status != "launching":
                continue
            q.status = prev_status
            if q.has_scene:
                self._step(True, f"stop scene {qid}", lambda qid=qid: self._safe_stop_scene(qid))
        running = [q for q in self.questions.values() if q.status == "running"]
        if not running:
            return
        LOG.warning("shutting down %s running challenge(s) reason=%s", len(running), reason)
        for q in running:
            try:
                self._suspend_question(q, reason=reason, best_effort=True)
            except Exception:
                LOG.exception("shutdown cleanup failed qid=%s", q.question_id)

    def _reconcile_orphan_projects(self) -> None:
        """Stop active race projects left behind by a previous orchestrator process.

        Their submit tokens lived only in that process's memory, so their Workers can no longer
        submit flags, yet they keep dispatcher slots and model quota until project_max_duration.
        """
        self._reconcile_attempts += 1
        try:
            summaries = self.cairn.list_projects()
        except Exception as exc:
            if self._reconcile_attempts >= MAX_RECONCILE_ATTEMPTS:
                LOG.warning("giving up orphan race project reconciliation after %s attempts: %s", self._reconcile_attempts, exc)
                self._reconciled = True
            else:
                LOG.warning("orphan race project reconciliation failed (attempt %s): %s", self._reconcile_attempts, exc)
            return
        owned = {q.project_id for q in self.questions.values() if q.project_id}
        for summary in summaries:
            if summary.status != "active" or summary.id in owned:
                continue
            if not str(summary.title).startswith(RACE_PROJECT_PREFIX):
                continue
            LOG.warning("stopping orphan race project from a previous run project=%s title=%s", summary.id, summary.title)
            try:
                self._stop_project(summary.id)
            except Exception as exc:
                LOG.warning("failed to stop orphan race project=%s err=%s", summary.id, exc)
        self._reconciled = True

    def _load_state(self) -> dict[str, dict[str, Any]]:
        path = Path(self.config.state_file)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except Exception as exc:
            LOG.warning("ignoring unreadable orchestrator state file=%s err=%s", path, exc)
            return {}
        if not isinstance(payload, dict):
            return {}
        try:
            age = time.time() - float(payload.get("heartbeat_ts") or 0.0)
        except (TypeError, ValueError):
            age = float("inf")
        if age > self.config.state_restore_max_age_sec:
            LOG.warning("ignoring stale orchestrator state file=%s age=%.0fs", path, age)
            return {}
        decisions = payload.get("decisions")
        if isinstance(decisions, list):
            self.decisions = [d for d in decisions if isinstance(d, dict)]
            for d in self.decisions:
                try:
                    self._decision_seq = max(self._decision_seq, int(str(d.get("decision_id", "")).rsplit("_", 1)[-1]))
                except ValueError:
                    continue
        questions = payload.get("questions")
        if not isinstance(questions, dict):
            return {}
        restored = {str(qid): q for qid, q in questions.items() if isinstance(q, dict)}
        if restored:
            LOG.warning("restoring orchestrator state for %s challenge(s) from %s (age %.0fs)", len(restored), path, age)
        return restored

    @staticmethod
    def _apply_restored(q: TrackedQuestion, saved: dict[str, Any]) -> None:
        prev = str(saved.get("status") or "pending")
        # A question that was running when the previous process died is relaunched with priority;
        # its old project is stopped by _reconcile_orphan_projects. The platform stays authoritative
        # for "solved", so a saved "solved" that the platform reports incomplete is retried.
        q.status = {"revisit": "revisit", "exhausted": "exhausted"}.get(prev, "pending")
        try:
            q.reopen_count = int(saved.get("reopen_count") or 0)
            q.attempts_runs = int(saved.get("attempts_runs") or 0)
            q.cumulative_active_sec = float(saved.get("cumulative_active_sec") or 0.0)
        except (TypeError, ValueError):
            pass
        q.last_stop_reason = "orchestrator_restart" if prev == "running" else saved.get("last_stop_reason")

    def _handle_signal(self, signum, frame) -> None:
        LOG.warning("received signal %s; stopping race loop and cleaning up", signum)
        self.stop()

    def _install_signal_handlers(self) -> dict[int, Any]:
        if threading.current_thread() is not threading.main_thread():
            return {}
        previous: dict[int, Any] = {}
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous[sig] = signal.getsignal(sig)
            signal.signal(sig, self._handle_signal)
        return previous

    @staticmethod
    def _restore_signal_handlers(previous: dict[int, Any]) -> None:
        for sig, handler in previous.items():
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)

    def _safe_stop_scene(self, question_id: str) -> None:
        try:
            self.race.question_stop(question_id)
        except RaceApiError as exc:
            LOG.warning("question_stop failed qid=%s code=%s", question_id, exc.code)

    def _check_disk_watermark(self) -> None:
        now = time.monotonic()
        if now - self._last_disk_check_at < 300.0:
            return
        self._last_disk_check_at = now
        try:
            usage = shutil.disk_usage("/")
            free_gb = usage.free / (1024 ** 3)
            if free_gb < self.config.disk_min_free_gb:
                LOG.warning(
                    "LOW DISK WARNING: %.2f GB free (threshold %.1f GB); pruning solved attachments & stale prompts",
                    free_gb,
                    self.config.disk_min_free_gb,
                )
                att_root = Path(self.config.attachments_dir)
                for qid, q in self.questions.items():
                    if q.status in ("solved", "exhausted"):
                        qdir = att_root / qid
                        if qdir.is_dir():
                            shutil.rmtree(qdir, ignore_errors=True)
                prompt_tmp = Path("/tmp/cairn-prompts")
                if prompt_tmp.is_dir():
                    shutil.rmtree(prompt_tmp, ignore_errors=True)
        except Exception:
            pass

    def _save_state(self) -> None:
        try:
            path = Path(self.config.state_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            active_scenes, active_att = self._active_counts()
            payload = {
                "updated_at": datetime.now().isoformat(),
                "heartbeat_ts": round(time.time(), 3),
                "effective_max_scenes": self.effective_max_scenes,
                "max_attachments": self.config.max_attachments,
                "active_scenes": active_scenes,
                "active_attachments": active_att,
                "stale_timeout_sec": self.config.stale_timeout_sec,
                "max_reopens": self.config.max_reopens,
                "max_attempts": 2,
                "decisions": list(self.decisions[-80:]),
                "questions": {
                    qid: {
                        "name": q.name,
                        "direction": q.direction,
                        "difficulty": q.difficulty,
                        "score": q.score,
                        "has_scene": q.has_scene,
                        "status": q.status,
                        "project_id": q.project_id,
                        "current_user_solved": q.current_user_solved,
                        "total_flag_num": q.total_flag_num,
                        "reopen_count": q.reopen_count,
                        "attempts_runs": q.attempts_runs,
                        "budget_sec": q.budget_sec,
                        "started_wall_at": q.started_wall_at,
                        "last_progress_wall_at": q.last_progress_wall_at,
                        "cumulative_active_sec": round(
                            q.cumulative_active_sec
                            + (max(0.0, time.monotonic() - q.started_at) if q.started_at is not None else 0.0),
                            1,
                        ),
                        "last_stop_reason": q.last_stop_reason,
                    }
                    for qid, q in self.questions.items()
                },
            }
            path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as exc:
            LOG.warning("failed to persist orchestrator state: %s", exc)

    def _wait_until_start(self) -> None:
        if not self.config.start_at:
            return
        target = datetime.fromisoformat(self.config.start_at)
        while not self._stop_event.is_set():
            now = datetime.now(target.tzinfo)
            remaining = (target - now).total_seconds()
            if remaining <= 0:
                LOG.info("scheduled start_at=%s reached; launching competition loop!", self.config.start_at)
                return
            LOG.info("waiting for scheduled start_at=%s (%.1fs remaining)", self.config.start_at, remaining)
            self._stop_event.wait(min(remaining, 15.0))

    def _past_end_time(self) -> bool:
        if not self.config.end_at:
            return False
        target = datetime.fromisoformat(self.config.end_at)
        return datetime.now(target.tzinfo) >= target

    def tick(self) -> None:
        if not self._reconciled:
            self._reconcile_orphan_projects()
        now = time.monotonic()
        if not self._has_polled or (now - self._last_poll_at >= self.config.poll_interval_sec):
            self.poll_questions()
            self._last_poll_at = now
            self._has_polled = True
        self._monitor_running()
        self._dispatch_pending()
        self._check_disk_watermark()

    def run(
        self,
        *,
        max_ticks: int | None = None,
        embed_bridge: bool = True,
        install_signal_handlers: bool = True,
    ) -> None:
        # The orchestrator runs as PID 1 of its container, where SIGTERM is ignored unless a handler
        # is installed: without this, `systemctl stop` / `docker stop` could only SIGKILL it.
        previous_handlers = self._install_signal_handlers() if install_signal_handlers else {}
        exit_reason = "orchestrator_stopped"
        if embed_bridge:
            self.start_embedded_bridge()
        try:
            self._wait_until_start()
            ticks = 0
            while not self._stop_event.is_set():
                if self._past_end_time():
                    LOG.info("competition end_at=%s reached; stopping cleanly", self.config.end_at)
                    exit_reason = "race_end_at_reached"
                    break
                try:
                    self.tick()
                except Exception:
                    LOG.exception("orchestrator tick failed; continuing after interval")
                ticks += 1
                if max_ticks is not None and ticks >= max_ticks:
                    exit_reason = "max_ticks_reached"
                    break
                self._stop_event.wait(self.config.tick_interval_sec)
        finally:
            try:
                self._shutdown_all(exit_reason)
            finally:
                if self._launch_pool is not None:
                    self._launch_pool.shutdown(wait=False, cancel_futures=True)
                    self._launch_pool = None
                if embed_bridge:
                    self.stop_embedded_bridge()
                self._restore_signal_handlers(previous_handlers)

    def stop(self) -> None:
        self._stop_event.set()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(name)s %(message)s")
    ap = argparse.ArgumentParser(description="Official AI-Race Master Orchestrator")
    ap.add_argument("--race-base-url", default=os.environ.get("RACE_BASE_URL", ""), required=False)
    ap.add_argument("--agent-token", default=os.environ.get("RACE_AGENT_TOKEN", ""), required=False)
    ap.add_argument("--cairn-url", default=os.environ.get("CAIRN_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--cairn-admin-token", default=os.environ.get("CAIRN_ADMIN_TOKEN") or None)
    ap.add_argument("--bridge-host", default=os.environ.get("BRIDGE_HOST", "127.0.0.1"))
    ap.add_argument("--bridge-port", type=int, default=int(os.environ.get("BRIDGE_PORT", "8098")))
    ap.add_argument("--max-scenes", type=int, default=int(os.environ.get("MAX_SCENES", "2")))
    ap.add_argument("--max-attachments", type=int, default=int(os.environ.get("MAX_ATTACHMENTS", "2")))
    ap.add_argument("--poll-interval", type=float, default=float(os.environ.get("POLL_INTERVAL", "30")))
    ap.add_argument("--start-at", default=os.environ.get("RACE_START_AT") or None)
    ap.add_argument("--end-at", default=os.environ.get("RACE_END_AT") or None)
    ap.add_argument("--state-file", default="runtime/race-orchestrator-state.json")
    args = ap.parse_args()

    if not args.race_base_url or not args.agent_token:
        ap.error("--race-base-url (or RACE_BASE_URL) and --agent-token (or RACE_AGENT_TOKEN) are required")

    cfg = OrchestratorConfig(
        race_base_url=args.race_base_url,
        agent_token=args.agent_token,
        cairn_url=args.cairn_url,
        cairn_admin_token=args.cairn_admin_token,
        bridge_host=args.bridge_host,
        bridge_port=args.bridge_port,
        max_scenes=args.max_scenes,
        max_attachments=args.max_attachments,
        poll_interval_sec=args.poll_interval,
        start_at=args.start_at,
        end_at=args.end_at,
        state_file=args.state_file,
    )
    orch = RaceOrchestrator(cfg)
    orch.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

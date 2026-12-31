"""Review batch 2 regressions: lease fencing, multi-target deploy, cancel/retry.

Each test here pins one deterministic failure from the code-level review
(P1-5 lease/heartbeat/fencing, P1-6 cancel/retry state machine, P1-7
multi-target deployment):

* a long step must keep its lease alive (heartbeat thread), so a second
  worker never recovers a run that is still executing;
* recovery must re-check the lease at apply time — a lease renewed while
  the probe was in flight, or a run that already reached a terminal
  state, must not be overwritten;
* an old worker whose lease was taken away must not overwrite the new
  owner's terminal state;
* the scheduler must not claim a batch and let the queued claims expire
  while the first one executes;
* a multi-target deployment keeps ``task_id`` pointing at the task, does
  not report a terminal status while other targets are still running,
  and aggregates the final status from every target;
* cancelling a not-yet-started task converges to CANCELLED and frees the
  environment (deployment record included); retrying clears the cancel
  flag and re-opens the deployment record instead of being cancelled
  again instantly or leaving the environment blocked forever.
"""

from __future__ import annotations

import datetime as dt
import time
from typing import Any

import pytest
from shared.config import Settings
from shared.dbtypes import utcnow
from shared.task_protocol import (
    DECISION_UNKNOWN,
    PROBE_UNREACHABLE,
    Task,
    TaskRun,
    apply_recovery,
    claim_runs,
    renew_leases,
)
from shared.task_protocol.models import LeaseRecovery
from sqlalchemy import select, text
from sqlalchemy.orm import Session, sessionmaker
from worker.runner import Runner
from worker.scheduler import Scheduler

from backend.app.orchestrator.service import TaskService
from backend.tests.test_worker_deploy import (
    CHECKSUM,
    DeployPort,
    _deployment,
    _seed_deployment,
    _seed_server,
)
from backend.tests.test_worker_execution import FakePort
from backend.tests.test_worker_execution import _seed_server as _seed_check_server
from backend.tests.test_worker_execution import _seed_task as _seed_check_task


def _factory(db: Session) -> sessionmaker[Session]:
    return sessionmaker(bind=db.get_bind(), expire_on_commit=False, future=True)


def _make_run(
    db: Session,
    *,
    status: str = "EXECUTING",
    lease_owner: str = "worker-a",
    lease_expires_at: dt.datetime | None = None,
) -> TaskRun:
    task = Task(
        kind="server.check",
        title="check",
        status="RUNNING",
        idempotency_key=None,
        params_json={},
        target_snapshot_json={"server_ids": [1]},
        requested_by=1,
        requested_by_name="tester",
        queued_at=utcnow(),
    )
    db.add(task)
    db.flush()
    run = TaskRun(
        task_id=task.id,
        server_id=1,
        server_snapshot_json={"server_id": 1},
        status=status,
        attempt=1,
        lease_owner=lease_owner,
        lease_expires_at=lease_expires_at,
        heartbeat_at=utcnow(),
    )
    db.add(run)
    db.commit()
    return run


# --------------------------------------------------------------------------
# P1-5 fencing: recovery and renewal must not overwrite live/terminal runs
# --------------------------------------------------------------------------
class TestRecoveryFencing:
    def test_recovery_aborts_when_lease_was_renewed_during_probe(self, db: Session) -> None:
        # Lease was expired when the recovery pass listed the run, but the
        # owner heartbeated while the probe ran: apply must re-check.
        run = _make_run(db, lease_expires_at=utcnow() + dt.timedelta(seconds=60))
        outcome = apply_recovery(
            db,
            run_id=int(run.id),
            decision=DECISION_UNKNOWN,
            probe=PROBE_UNREACHABLE,
            decided_by="worker-b",
        )
        assert outcome is None
        db.refresh(run)
        assert run.status == "EXECUTING"
        assert run.lease_owner == "worker-a"
        rows = list(
            db.execute(select(LeaseRecovery).where(LeaseRecovery.run_id == run.id)).scalars()
        )
        assert rows == []

    def test_recovery_never_overwrites_a_terminal_run(self, db: Session) -> None:
        run = _make_run(
            db,
            status="SUCCESS",
            lease_owner="",
            lease_expires_at=utcnow() - dt.timedelta(seconds=60),
        )
        outcome = apply_recovery(
            db,
            run_id=int(run.id),
            decision=DECISION_UNKNOWN,
            probe=PROBE_UNREACHABLE,
            decided_by="worker-b",
        )
        assert outcome is None
        db.refresh(run)
        assert run.status == "SUCCESS"

    def test_renew_does_not_resurrect_a_terminal_run(self, db: Session) -> None:
        run = _make_run(
            db,
            status="FAILED",
            lease_owner="worker-a",
            lease_expires_at=utcnow() - dt.timedelta(seconds=60),
        )
        renewed = renew_leases(db, owner="worker-a", run_ids=[int(run.id)], lease_seconds=60)
        assert renewed == 0
        db.refresh(run)
        assert run.status == "FAILED"
        assert run.lease_expires_at is not None
        assert run.lease_expires_at < utcnow()


class TestHeartbeatDuringLongStep:
    def test_long_step_keeps_its_lease_alive(self, db: Session, settings: Settings) -> None:
        server_id, _ = _seed_check_server(db)
        _task, run = _seed_check_task(db, server_id)
        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=2)
        assert len(claimed) == 1
        claim_expiry = claimed[0].lease_expires_at
        assert claim_expiry is not None

        observed: dict[str, Any] = {}
        factory = _factory(db)

        def slow_once() -> None:
            if observed:
                return
            # Sleep past the original lease expiry; a heartbeat thread must
            # have pushed the lease out in the meantime.
            time.sleep(2.6)
            with factory() as other:
                row = other.get(TaskRun, int(run.id))
                assert row is not None
                observed["lease_expires_at"] = row.lease_expires_at
                observed["now"] = utcnow()

        cfg = settings.model_copy(update={"lease_seconds": 5, "heartbeat_seconds": 1})
        runner = Runner(
            db,
            cfg,
            worker_id="worker-a",
            port_factory=lambda: FakePort(on_run=slow_once),
        )
        outcome = runner.execute(claimed[0])
        assert outcome.status == "SUCCESS"
        assert observed["lease_expires_at"] is not None
        assert observed["lease_expires_at"] > observed["now"], (
            "lease lapsed mid-step: another worker would recover a live run"
        )
        assert observed["lease_expires_at"] > claim_expiry

    def test_old_worker_cannot_overwrite_new_terminal_state(
        self, db: Session, settings: Settings
    ) -> None:
        server_id, _ = _seed_check_server(db)
        _task, run = _seed_check_task(db, server_id)
        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=30)
        factory = _factory(db)
        stolen = {"done": False}

        def steal() -> None:
            if stolen["done"]:
                return
            stolen["done"] = True
            # Recovery (or another worker) settled the run while we worked.
            with factory() as other:
                row = other.get(TaskRun, int(run.id))
                assert row is not None
                row.status = "UNKNOWN"
                row.lease_owner = ""
                row.lease_expires_at = None
                other.commit()

        runner = Runner(
            db,
            settings,
            worker_id="worker-a",
            port_factory=lambda: FakePort(on_run=steal),
        )
        runner.execute(claimed[0])
        db.expire_all()
        row = db.get(TaskRun, int(run.id))
        assert row is not None
        assert row.status == "UNKNOWN", "old worker overwrote the settled state"


class TestSchedulerClaiming:
    def test_second_run_is_not_claimed_while_first_executes(
        self, db: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server_id, _ = _seed_check_server(db)
        task1, _run1 = _seed_check_task(db, server_id)
        # The seed helper uses idempotency_key=""; a second task needs its
        # own key or the unique constraint (correctly) refuses it.
        task1.idempotency_key = "batch2-first"
        db.commit()
        _task2, run2 = _seed_check_task(db, server_id)

        import worker.db as worker_db

        factory = _factory(db)
        monkeypatch.setattr(worker_db, "_factory", factory)
        monkeypatch.setattr(worker_db, "_engine", db.get_bind())

        scheduler = Scheduler(worker_id="tick-worker", settings=settings)
        monkeypatch.setattr(
            scheduler,
            "_probe_remote",
            lambda session, r: ("unreachable", {"error": "unused"}),
        )

        seen: list[str] = []
        original_execute = Runner.execute

        def spying_execute(self: Runner, claimed: Any) -> Any:
            with factory() as other:
                row = other.get(TaskRun, int(run2.id))
                assert row is not None
                seen.append(row.status)
            return original_execute(self, claimed)

        monkeypatch.setattr(Runner, "execute", spying_execute)
        original_init = Runner.__init__

        def patched_init(
            self: Runner,
            session: Session,
            cfg: Settings,
            *,
            worker_id: str,
            port_factory: Any = None,
            **kwargs: Any,
        ) -> None:
            original_init(
                self, session, cfg, worker_id=worker_id, port_factory=FakePort, **kwargs
            )

        monkeypatch.setattr(Runner, "__init__", patched_init)

        assert scheduler.tick() is True
        # While the first run executed, the second must still be WAITING —
        # not claimed-and-queued with a lease ticking down.
        assert seen and seen[0] == "WAITING", seen
        db.expire_all()
        row = db.get(TaskRun, int(run2.id))
        assert row is not None
        assert row.status == "SUCCESS"


# --------------------------------------------------------------------------
# P1-7 multi-target deployment
# --------------------------------------------------------------------------
def _add_second_target(db: Session, task: Task, first_server_id: int) -> TaskRun:
    from backend.app.inventory.models import HOSTKEY_VERIFIED, Server

    cred_id = db.execute(
        text("SELECT credential_id FROM ops_servers WHERE id = :id"),
        {"id": first_server_id},
    ).scalar_one()
    server = Server(
        name="deploy-host-2",
        hostname="127.0.0.2",
        port=22,
        ssh_user="opstest",
        credential_id=cred_id,
        description="",
        status="active",
        host_key_state=HOSTKEY_VERIFIED,
        host_key_fingerprint="SHA256:" + "B" * 43,
        host_key_algorithm="ssh-ed25519",
        last_check_detail="",
    )
    db.add(server)
    db.flush()
    run = TaskRun(
        task_id=task.id,
        server_id=int(server.id),
        server_snapshot_json={"server_id": int(server.id)},
        status="WAITING",
        attempt=1,
    )
    db.add(run)
    db.commit()
    return run


class TestMultiTargetDeployment:
    def test_two_targets_both_run_and_record_aggregates(
        self, db: Session, settings: Settings
    ) -> None:
        sid = _seed_server(db)
        task, run1, dep = _seed_deployment(db, sid)
        run2 = _add_second_target(db, task, sid)

        port = DeployPort(checksum=CHECKSUM)
        runner = Runner(db, settings, worker_id="worker-a", port_factory=lambda: port)

        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=60)
        assert [c.run_id for c in claimed] == [int(run1.id)]
        outcome1 = runner.execute(claimed[0])
        assert outcome1.status == "SUCCESS", outcome1.detail
        # One target done, one still queued: the record must not claim a
        # terminal status (that would unblock the environment early), and
        # task_id must still point at the task, not at run1.
        record = _deployment(db, dep)
        assert record["status"] == "RUNNING", record
        task_id = db.execute(
            text("SELECT task_id FROM ops_deployments WHERE id = :id"), {"id": dep}
        ).scalar_one()
        assert int(task_id) == int(task.id)

        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=60)
        assert [c.run_id for c in claimed] == [int(run2.id)]
        outcome2 = runner.execute(claimed[0])
        assert outcome2.status == "SUCCESS", outcome2.detail
        assert _deployment(db, dep)["status"] == "SUCCEEDED"

    def test_one_target_failing_fails_the_record_after_both_finish(
        self, db: Session, settings: Settings
    ) -> None:
        sid = _seed_server(db)
        task, run1, dep = _seed_deployment(db, sid)
        run2 = _add_second_target(db, task, sid)

        failing = DeployPort(checksum=CHECKSUM, fail_at=("curl",), fail_times=1)
        runner = Runner(db, settings, worker_id="worker-a", port_factory=lambda: failing)
        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=60)
        assert [c.run_id for c in claimed] == [int(run1.id)]
        outcome1 = runner.execute(claimed[0])
        assert outcome1.status == "FAILED"
        # Still one target to go: not terminal yet.
        assert _deployment(db, dep)["status"] == "RUNNING"

        ok = DeployPort(checksum=CHECKSUM)
        runner2 = Runner(db, settings, worker_id="worker-a", port_factory=lambda: ok)
        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=60)
        assert [c.run_id for c in claimed] == [int(run2.id)]
        outcome2 = runner2.execute(claimed[0])
        assert outcome2.status == "SUCCESS", outcome2.detail
        # The second target must not overwrite the first target's failure
        # with a blanket SUCCEEDED.
        assert _deployment(db, dep)["status"] == "FAILED"


# --------------------------------------------------------------------------
# P1-6 cancel / retry convergence
# --------------------------------------------------------------------------
class TestCancelRetryConvergence:
    def test_cancel_waiting_deploy_converges_and_frees_environment(self, db: Session) -> None:
        sid = _seed_server(db)
        task, run, dep = _seed_deployment(db, sid)
        service = TaskService(db)
        cancelled = service.cancel(
            int(task.id),
            actor_id=1,
            actor_name="tester",
            reason="stop",
            confirm=True,
        )
        assert cancelled.status == "CANCELLED"
        assert cancelled.finished_at is not None
        db.refresh(run)
        assert run.status == "CANCELLED"
        assert _deployment(db, dep)["status"] == "CANCELLED"

    def test_retry_after_cancel_clears_cancel_flag_and_reopens_deployment(
        self, db: Session, settings: Settings
    ) -> None:
        sid = _seed_server(db)
        task, run, dep = _seed_deployment(db, sid)
        service = TaskService(db)
        service.cancel(int(task.id), actor_id=1, actor_name="tester", reason="stop", confirm=True)
        retried = service.retry(int(task.id), actor_id=1, actor_name="tester", reason="again")
        assert retried.status == "QUEUED"
        assert retried.cancel_requested_at is None
        db.refresh(run)
        assert run.status == "WAITING"
        assert _deployment(db, dep)["status"] == "PENDING"

        # And the retried run really executes instead of being cancelled
        # again by the stale flag.
        port = DeployPort(checksum=CHECKSUM)
        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=60)
        runner = Runner(db, settings, worker_id="worker-a", port_factory=lambda: port)
        outcome = runner.execute(claimed[0])
        assert outcome.status == "SUCCESS", outcome.detail
        assert _deployment(db, dep)["status"] == "SUCCEEDED"

    def test_retry_after_failure_reopens_deployment_record(
        self, db: Session, settings: Settings
    ) -> None:
        sid = _seed_server(db)
        task, _run, dep = _seed_deployment(db, sid)
        failing = DeployPort(checksum=CHECKSUM, fail_at=("curl",), fail_times=1)
        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=60)
        runner = Runner(db, settings, worker_id="worker-a", port_factory=lambda: failing)
        assert runner.execute(claimed[0]).status == "FAILED"
        assert _deployment(db, dep)["status"] == "FAILED"

        service = TaskService(db)
        # Task status is folded by the scheduler in production; do the fold.
        from shared.task_protocol import recompute_task_status

        recompute_task_status(db, task_id=int(task.id))
        service.retry(int(task.id), actor_id=1, actor_name="tester", reason="again")
        assert _deployment(db, dep)["status"] == "PENDING"

        ok = DeployPort(checksum=CHECKSUM)
        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=60)
        runner2 = Runner(db, settings, worker_id="worker-a", port_factory=lambda: ok)
        outcome = runner2.execute(claimed[0])
        assert outcome.status == "SUCCESS", outcome.detail
        assert _deployment(db, dep)["status"] == "SUCCEEDED"

    def test_cancel_flagged_claimed_deploy_still_settles_record(
        self, db: Session, settings: Settings
    ) -> None:
        sid = _seed_server(db)
        task, _run, dep = _seed_deployment(db, sid)
        claimed = claim_runs(db, owner="worker-a", limit=1, lease_seconds=60)
        service = TaskService(db)
        service.cancel(int(task.id), actor_id=1, actor_name="tester", reason="stop", confirm=True)
        port = DeployPort(checksum=CHECKSUM)
        runner = Runner(db, settings, worker_id="worker-a", port_factory=lambda: port)
        outcome = runner.execute(claimed[0])
        assert outcome.status == "CANCELLED"
        assert _deployment(db, dep)["status"] == "CANCELLED"

    def test_resolve_retry_clears_cancel_and_requeues_task(self, db: Session) -> None:
        sid = _seed_server(db)
        task, run, dep = _seed_deployment(db, sid)
        # Simulate: cancel requested, run then parked UNKNOWN by recovery,
        # deployment record left RUNNING.
        task.status = "CANCELLING"
        task.cancel_requested_at = utcnow()
        run.status = "UNKNOWN"
        db.execute(
            text("UPDATE ops_deployments SET status = 'RUNNING' WHERE id = :id"),
            {"id": dep},
        )
        db.commit()

        service = TaskService(db)
        resolved = service.resolve_run(
            int(run.id),
            actor_id=1,
            actor_name="tester",
            verdict="retry",
            reason="nothing landed",
        )
        assert resolved.status == "WAITING"
        db.refresh(task)
        assert task.status == "QUEUED"
        assert task.cancel_requested_at is None
        assert _deployment(db, dep)["status"] == "PENDING"

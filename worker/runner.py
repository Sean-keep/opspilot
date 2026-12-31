"""Execute one claimed run.

This is the S1 -> S2 seam: the API no longer decrypts credentials or opens
sockets to managed hosts. It writes a task; this module picks the run up and
does the work.

Cancel semantics, which are not rollback semantics:

* a run that has not started a step is cancelled outright
* a run mid-step records ``cancel_requested_at`` / ``remote_signal_sent`` /
  ``remote_exit_after_signal`` in the step's ``result_json`` **before** it is
  marked cancelled, so the stop has evidence
* steps that already completed stay completed; undoing them is a separate
  rollback task

Every remote command goes through :mod:`shared.executor` as an argv list.
"""

from __future__ import annotations

import datetime as dt
import json
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import Any

from shared.actions.base import resolve as resolve_action
from shared.checks import CheckError, collect_facts
from shared.config import Settings
from shared.crypto import CryptoError, decrypt_secret
from shared.dbtypes import utcnow
from shared.deploy_plan import (
    PlanStep,
    build_deploy_plan,
    build_restore_plan,
    inputs_from_mapping,
)
from shared.executor.keys import staged_private_key
from shared.executor.port import (
    ExecContext,
    TransportError,
)
from shared.executor.ssh import SshExecPort
from shared.logsetup import get_logger
from shared.ops_actions import (
    OpsActionRefused,
    execute_action,
    fetch_logs,
    resolve_effective,
    validate_target,
)
from shared.ops_discovery import collect_ops_tasks
from shared.redaction import redact, redact_params, redact_text
from shared.task_protocol import (
    IDEMPOTENCY_DESTRUCTIVE,
    IDEMPOTENCY_SAFE,
    RUN_ACTIVE,
    RUN_CANCELLED,
    RUN_CANCELLING,
    RUN_EXECUTING,
    RUN_FAILED,
    RUN_SUCCESS,
    RUN_UNKNOWN,
    RUN_VERIFYING,
    RUN_WAITING,
    Task,
    TaskLog,
    TaskRun,
    TaskStep,
    ensure_run_transition,
)
from shared.task_protocol.claim import ClaimedRun, renew_leases
from shared.templates import (
    SERVER_VALUE_KEYS,
    TemplateApplyParams,
    TemplateError,
    TemplateSpec,
    plan_template_apply,
)
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

log = get_logger(__name__)

#: Kinds this worker executes. Widened together with
#: ``backend.app.orchestrator.service.TASK_KINDS`` — a kind one side accepts and
#: the other ignores is a task that sits in the queue forever.
SUPPORTED_KINDS = frozenset(
    {
        "server.check",
        "app.deploy",
        "app.rollback",
        "template.apply",
        "ops.discover",
        "ops.action",
        "ops.logs",
    }
)

#: Terminal run states a worker may settle a deployment record from.
#: Deliberately narrower than ``RUN_TERMINAL``: ``UNKNOWN`` is terminal
#: for scheduling, but it awaits a human verdict. Lease recovery parks a
#: run there with ``lease_owner=""`` and the attempt unchanged, so
#: treating it as settleable would let the zombie worker that ran that
#: attempt settle the record and release the environment mutex,
#: bypassing the verdict entirely.
RUN_SETTLEABLE = frozenset({RUN_SUCCESS, RUN_FAILED, RUN_CANCELLED})


class RunBlocked(Exception):
    """A precondition failed before any remote command could run.

    Distinct from a step failure: nothing was attempted on the host, so there
    is no partial state to explain or undo.
    """

# Read-only argv used by server.check. Fixed list, no substitution.
# (The parsing lives in shared.checks.collect_facts.)


class RunOutcome:
    """What happened to one run, for the caller to log and move on."""

    __slots__ = ("cancelled", "detail", "failed_step_key", "status")

    def __init__(
        self,
        status: str,
        detail: str = "",
        *,
        cancelled: bool = False,
        failed_step_key: str = "",
    ) -> None:
        self.status = status
        self.detail = detail
        self.cancelled = cancelled
        #: Which plan step stopped the run. Empty when the run failed before
        #: or between steps — the deployment restore policy keys off this, so
        #: "I don't know" must stay distinguishable from "the last one".
        self.failed_step_key = failed_step_key


class Runner:
    """Executes claimed runs against real hosts.

    ``port_factory`` is injectable so tests can drive the executor without
    opening a socket. Production passes nothing and gets ``SshExecPort``.
    """

    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        worker_id: str,
        port_factory: Any | None = None,
        session_factory: Callable[[], Session] | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.worker_id = worker_id
        self._port_factory = port_factory
        # The heartbeat thread needs its own session: a SQLAlchemy session
        # is not thread-safe, and the executing thread holds this one for
        # the whole step. Default to new sessions on the same bind.
        self._session_factory: Callable[[], Session] = session_factory or sessionmaker(
            bind=session.get_bind(), expire_on_commit=False, future=True
        )
        self._seq = 0
        self._lease_lost = threading.Event()
        # The attempt this execution is running as. Fencing keys on it:
        # after a human retry bumps attempt (and another worker — possibly
        # with the same worker_id — re-claims), a zombie execution of the
        # old attempt must not write side effects or terminal state.
        self._attempt: int | None = None

    @contextmanager
    def _heartbeat_thread(self, run_id: int) -> Iterator[None]:
        """Keep the lease alive while a step runs, however long it takes.

        Heartbeating only *between* steps is not enough: one SSH command
        may run for ``ssh_command_timeout`` (600s by default) against a
        30s lease, so recovery would declare a live run orphaned and a
        second worker would execute it again. This thread renews every
        ``heartbeat_seconds`` on its own session. If a renewal finds the
        lease gone, it flags ``_lease_lost``; the executing thread checks
        that between steps and every terminal write is fenced on
        ``lease_owner`` anyway, so a stale worker cannot overwrite the
        state whoever took the run settled on.
        """
        attempt = self._attempt
        self._lease_lost.clear()
        stop = threading.Event()
        interval = max(
            0.05,
            min(
                float(self.settings.heartbeat_seconds),
                float(self.settings.lease_seconds) / 3.0,
            ),
        )

        def beat() -> None:
            while not stop.wait(interval):
                try:
                    with self._session_factory() as session:
                        renewed = renew_leases(
                            session,
                            owner=self.worker_id,
                            run_ids=[run_id],
                            lease_seconds=self.settings.lease_seconds,
                            attempts={run_id: attempt} if attempt is not None else None,
                        )
                except Exception:
                    # A transient DB error must not kill the heartbeat;
                    # the next beat retries well inside the lease window.
                    log.exception("worker.heartbeat_failed", run_id=run_id)
                    continue
                if renewed != 1:
                    self._lease_lost.set()
                    return

        thread = threading.Thread(
            target=beat, name=f"opspilot-heartbeat-{run_id}", daemon=True
        )
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=interval + 5)

    def _make_port(self) -> Any:
        if self._port_factory is not None:
            return self._port_factory()
        return SshExecPort(
            connect_timeout=self.settings.ssh_connect_timeout,
            default_timeout=self.settings.ssh_command_timeout,
        )

    # ------------------------------------------------------------------
    # Fencing: side effects only while we still hold this attempt's lease
    # ------------------------------------------------------------------
    def _expected_attempt(self, run: TaskRun | None = None) -> int | None:
        if self._attempt is not None:
            return self._attempt
        return int(run.attempt) if run is not None else None

    @contextmanager
    def _fence(
        self, run_id: int, attempt: int | None = None, *, settle: bool = False
    ) -> Iterator[bool]:
        """Lock the run row iff this execution still owns it.

        ``SELECT ... WHERE id AND lease_owner=me AND attempt=mine AND
        status IN RUN_ACTIVE FOR UPDATE``; the caller writes its side
        effect in the same transaction and commits before exiting, so
        the check and the write are atomic against recovery/retry.
        Yields False (transaction rolled back) when the lease/attempt
        is gone — the caller must then write nothing.

        ``settle=True`` is for deployment-record settlement, which also
        runs *after* this run reached a settleable terminal state (lease
        already released): then attempt must still match and the owner
        must be us or nobody. A different owner, or a newer attempt,
        refuses. ``UNKNOWN`` never passes, even at the same attempt with
        no owner — that is exactly the row lease recovery leaves behind,
        and only a human verdict may move it (see ``RUN_SETTLEABLE``).
        """
        expected = attempt if attempt is not None else self._attempt
        conditions = [TaskRun.id == run_id]
        if expected is not None:
            conditions.append(TaskRun.attempt == expected)
        if settle:
            conditions.append(
                or_(
                    (TaskRun.status.in_(sorted(RUN_ACTIVE)))
                    & (TaskRun.lease_owner == self.worker_id),
                    (TaskRun.status.in_(sorted(RUN_SETTLEABLE)))
                    & (TaskRun.lease_owner.in_([self.worker_id, ""])),
                )
            )
        else:
            conditions.append(TaskRun.lease_owner == self.worker_id)
            conditions.append(TaskRun.status.in_(sorted(RUN_ACTIVE)))
        row = self.session.execute(
            select(TaskRun.id).where(*conditions).with_for_update()
        ).scalar_one_or_none()
        if row is None:
            self.session.rollback()
            yield False
            return
        try:
            yield True
        except Exception:
            self.session.rollback()
            raise

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------
    def _next_seq(self, run_id: int) -> int:
        current = self.session.execute(
            select(func.coalesce(func.max(TaskLog.seq), 0)).where(TaskLog.run_id == run_id)
        ).scalar_one()
        self._seq = int(current) + 1
        return self._seq

    def log(
        self,
        run_id: int,
        message: str,
        *,
        level: str = "info",
        stream: str = "system",
        step_id: int | None = None,
    ) -> bool:
        """Append one log line. The message is redacted before it is stored.

        Fenced: a zombie execution whose lease/attempt was taken away
        writes no log lines into the new attempt's record. Returns
        whether the line landed.
        """
        with self._fence(run_id) as owned:
            if not owned:
                return False
            self.session.add(
                TaskLog(
                    run_id=run_id,
                    step_id=step_id,
                    seq=self._next_seq(run_id),
                    ts=utcnow(),
                    level=level,
                    stream=stream,
                    message=redact_text(message)[:8000],
                )
            )
            self.session.commit()
        return True

    # ------------------------------------------------------------------
    # Cancellation
    # ------------------------------------------------------------------
    def _cancel_requested(self, run_id: int) -> bool:
        """Has the operator asked this run to stop?

        Both signals matter. ``TaskService.cancel`` flips active runs to
        ``CANCELLING``, but a run claimed *after* that sweep is only marked at
        the task level — a worker that looked solely at the run row would
        happily execute work the operator already stopped.

        ``refresh`` is not optional: this session is long-lived and
        ``expire_on_commit=False``, so a plain ``get`` hands back the row as
        this worker last saw it and never notices the API's commit.
        """
        run = self.session.get(TaskRun, run_id)
        if run is None:
            return False
        self.session.refresh(run)
        if run.status == RUN_CANCELLING:
            return True
        task = self.session.get(Task, run.task_id)
        if task is None:
            return False
        self.session.refresh(task)
        return task.cancel_requested_at is not None

    def _record_cancel_evidence(
        self,
        step: TaskStep,
        *,
        requested_at: dt.datetime | None,
        signal_sent: bool,
        remote_exit: int | None,
        run: TaskRun | None = None,
    ) -> bool:
        """Store what we actually did to stop the remote work.

        Only changing the database row and calling it cancelled is not
        acceptable: the evidence has to say a signal was delivered and what the
        remote did afterwards.
        """
        payload = dict(step.result_json or {})
        payload["cancel"] = {
            "cancel_requested_at": (requested_at or utcnow()).isoformat(),
            "remote_signal_sent": signal_sent,
            "remote_exit_after_signal": remote_exit,
            "handled_by": self.worker_id,
        }
        scrubbed = redact(payload)
        run_id = int(run.id) if run is not None else int(step.run_id)
        with self._fence(run_id, self._expected_attempt(run)) as owned:
            if not owned:
                return False
            step.result_json = (
                scrubbed if isinstance(scrubbed, dict) else {"value": scrubbed}
            )
            self.session.commit()
        return True

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------
    def execute(self, claimed: ClaimedRun) -> RunOutcome:
        run = self.session.get(TaskRun, claimed.run_id)
        if run is None:
            return RunOutcome(RUN_FAILED, "run vanished before execution")
        self.session.refresh(run)
        # Entry fence: the claim we were handed must still be the live
        # one — same owner, same attempt, still active. A stale claim
        # (recovered, retried, resolved meanwhile) executes nothing and
        # writes nothing.
        if (
            run.lease_owner != self.worker_id
            or int(run.attempt) != int(claimed.attempt)
            or run.status not in RUN_ACTIVE
        ):
            return RunOutcome(RUN_FAILED, "lease lost before execution")
        self._attempt = int(claimed.attempt)

        if claimed.kind not in SUPPORTED_KINDS:
            return self._fail(run, f"unsupported task kind {claimed.kind!r}")

        self.log(run.id, f"run #{run.id} attempt {run.attempt} starting on server {run.server_id}")

        # A run already flagged for cancellation must never be walked forward
        # into EXECUTING — that would be a state-machine lie and would race the
        # operator's stop.
        if self._cancel_requested(run.id):
            outcome = self._cancel_before_work(run)
            self._settle_deployment(claimed, run, outcome)
            return outcome

        if not self._advance(run, RUN_EXECUTING):
            return RunOutcome(RUN_FAILED, "lease lost before execution")
        try:
            self._open_attempt(run)
        except RunBlocked:
            return RunOutcome(RUN_FAILED, "lease lost before execution")

        if self._cancel_requested(run.id):
            outcome = self._cancel_before_work(run)
            self._settle_deployment(claimed, run, outcome)
            return outcome

        handler = {
            "server.check": self._run_server_check,
            "app.deploy": self._run_deploy,
            "app.rollback": self._run_deploy,
            "template.apply": self._run_template_apply,
            "ops.discover": self._run_ops_discover,
            "ops.action": self._run_ops_job,
            "ops.logs": self._run_ops_job,
        }[claimed.kind]

        # The heartbeat thread covers the whole handler, so a single long
        # step cannot outlive its lease and be recovered under us.
        with self._heartbeat_thread(run.id):
            try:
                outcome = handler(claimed, run)
            except RunBlocked as exc:
                detail = redact_text(str(exc))
                self.log(run.id, f"run failed: {detail}", level="error")
                self._note_check(run, "failed", detail)
                outcome = self._fail(run, detail)
            except (TransportError, CheckError, CryptoError) as exc:
                detail = redact_text(str(exc))
                self.log(run.id, f"run failed: {detail}", level="error")
                self._note_check(run, "failed", detail)
                outcome = self._fail(run, detail)
            except Exception as exc:
                log.exception("worker.run_error", run_id=run.id)
                detail = redact_text(f"internal error: {exc}")
                self._note_check(run, "failed", detail)
                outcome = self._fail(run, detail)
        # Safety net for the deployment record: paths that never reached
        # _run_deploy's own bookkeeping (cancelled before work, blocked
        # before _deployment_started, crashed) must not leave the record
        # PENDING/RUNNING forever, blocking the environment.
        self._settle_deployment(claimed, run, outcome)
        return outcome

    def _settle_deployment(
        self, claimed: ClaimedRun, run: TaskRun, outcome: RunOutcome
    ) -> None:
        if claimed.kind not in ("app.deploy", "app.rollback"):
            return
        deployment_id = int((claimed.params or {}).get("deployment_id") or 0)
        if not deployment_id:
            return
        # Only settle from a run state that is actually recorded. A fenced
        # (lease-lost) outcome or an UNKNOWN run means a human / another
        # worker still owns the verdict; the record stays non-terminal
        # and keeps blocking the environment until then.
        self.session.expire(run)
        if run.status not in RUN_SETTLEABLE:
            return
        status = {
            RUN_SUCCESS: "SUCCEEDED",
            RUN_FAILED: "FAILED",
            RUN_CANCELLED: "CANCELLED",
        }[run.status]
        self._deployment_finished(
            deployment_id, status, outcome.detail, run_id=int(run.id), run=run
        )

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------
    @contextmanager
    def _session_to(self, server: dict[str, Any]) -> Iterator[tuple[ExecContext, Any]]:
        """Stage the key and yield a live ``(ctx, port)`` pair.

        The private key only exists on disk inside this ``with``; the context
        carries a path, never the material. Anything that needs a command on
        this host goes through here, which is also where the host-key gate and
        the credential lookup live — one place to refuse, not three.

        Raises :class:`RunBlocked` rather than returning a half-open session.
        """
        credential_id = server.get("credential_id")
        if not credential_id:
            raise RunBlocked("server has no credential bound")

        try:
            secret = decrypt_secret(self._load_credential_payload(int(credential_id)))
        except (CryptoError, TypeError, ValueError) as exc:
            raise RunBlocked(redact_text(str(exc))) from exc

        with staged_private_key(secret) as key_path:
            ctx = ExecContext(
                host=str(server["hostname"]),
                port=int(server.get("port") or 22),
                user=str(server.get("ssh_user") or ""),
                credential_id=int(credential_id),
                timeout=self.settings.ssh_command_timeout,
                host_key_fingerprint=str(server["host_key_fingerprint"]),
                extra={"key_filename": str(key_path)},
            )
            yield ctx, self._make_port()

    def _require_active_server(self, server: dict[str, Any]) -> None:
        if server.get("status") != "active":
            raise RunBlocked(
                f"server {server.get('id')} is {server.get('status')!r}, not active; "
                "refusing to run queued work against it"
            )

    def _require_verified_host(self, run: TaskRun, server: dict[str, Any]) -> None:
        if server.get("host_key_state") != "verified" or not server.get("host_key_fingerprint"):
            raise RunBlocked(
                "host key is not verified; an operator must confirm the fingerprint "
                "before any command runs"
            )

    # ------------------------------------------------------------------
    def _run_server_check(self, claimed: ClaimedRun, run: TaskRun) -> RunOutcome:
        """Collect system facts and store a snapshot.

        One step, ``SAFE`` to re-run: it only reads, and a second facts row is
        append-only history rather than corruption.
        """
        server = self._load_server(run.server_id)
        if server is None:
            return self._fail(run, f"server {run.server_id} no longer exists")

        try:
            self._require_active_server(server)
            self._require_verified_host(run, server)
        except RunBlocked as exc:
            detail = redact_text(str(exc))
            self._note_check(run, "failed", detail)
            return self._fail(run, detail)

        step = self._start_step(
            run,
            step_key="collect_facts",
            action="system.check_os",
            idempotency_class=IDEMPOTENCY_SAFE,
            params={"server_id": run.server_id},
        )

        if self._cancel_requested(run.id):
            return self._cancel_during_step(run, step, signal_sent=False, remote_exit=None)

        started = time.monotonic()
        try:
            with self._session_to(server) as (ctx, port):
                facts = collect_facts(port, ctx)
        except RunBlocked as exc:
            duration = int((time.monotonic() - started) * 1000)
            step.duration_ms = duration
            return self._fail_step(run, step, redact_text(str(exc)))
        except (TransportError, CheckError) as exc:
            duration = int((time.monotonic() - started) * 1000)
            step.duration_ms = duration
            return self._fail_step(run, step, redact_text(str(exc)))

        duration = int((time.monotonic() - started) * 1000)

        if self._cancel_requested(run.id):
            # The work landed, but the operator asked us to stop. Record the
            # evidence and let the cancel win — without pretending the facts
            # were not collected, and without walking a CANCELLING run forward
            # into VERIFYING.
            self._record_cancel_evidence(
                step, requested_at=run.finished_at, signal_sent=False,
                remote_exit=0, run=run,
            )
            self._close_step(
                step, "SUCCESS", run=run, duration_ms=duration,
                result_json={
                    **(step.result_json or {}),
                    "collected": True,
                    "os": facts.os_name,
                    "arch": facts.arch,
                },
            )
            self.log(run.id, "cancel arrived after collection finished; facts stored")
            return self._cancel_during_step(run, step, signal_sent=False, remote_exit=0)

        self._advance(run, RUN_VERIFYING)

        self._store_facts(run, step, facts, duration=duration)
        self.log(
            run.id,
            f"collected {facts.os_name} {facts.os_version} / {facts.arch} / "
            f"{facts.cpu_count} cpu / {facts.memory_total_mb} MB",
            step_id=step.id,
        )
        return self._succeed(run, step)

    # ------------------------------------------------------------------
    # Ops discovery (运维管理, read-only)
    # ------------------------------------------------------------------
    def _run_ops_discover(self, claimed: ClaimedRun, run: TaskRun) -> RunOutcome:
        """Collect systemd/Supervisor/cron/Python tasks into a snapshot.

        Same shape as ``server.check``: one ``SAFE`` step, fixed read-only
        argv, append-only snapshot row. Two deliberate differences: a
        failed round also writes a snapshot (``status='failed'``) so the
        UI can warn that the list it shows is stale, and nothing here
        touches ``last_check_*`` — that column belongs to server.check.

        Per-source degradation (no Supervisor, no systemd, ...) is not a
        run failure: the snapshot lands as ``partial`` with the reasons in
        its payload, because three good sources beat none.
        """
        server = self._load_server(run.server_id)
        if server is None:
            return self._fail(run, f"server {run.server_id} no longer exists")

        try:
            self._require_active_server(server)
            self._require_verified_host(run, server)
        except RunBlocked as exc:
            detail = redact_text(str(exc))
            self._store_ops_snapshot(
                run, status="failed", payload=None, error_detail=detail
            )
            return self._fail(run, detail)

        step = self._start_step(
            run,
            step_key="collect_ops_tasks",
            action="ops.discover",
            idempotency_class=IDEMPOTENCY_SAFE,
            params={"server_id": run.server_id},
        )

        if self._cancel_requested(run.id):
            return self._cancel_during_step(run, step, signal_sent=False, remote_exit=None)

        started = time.monotonic()
        try:
            with self._session_to(server) as (ctx, port):
                result = collect_ops_tasks(port, ctx)
        except (RunBlocked, TransportError) as exc:
            duration = int((time.monotonic() - started) * 1000)
            step.duration_ms = duration
            detail = redact_text(str(exc))
            self._store_ops_snapshot(
                run, status="failed", payload=None, error_detail=detail
            )
            # Not _fail_step: that mirrors onto last_check_*, which belongs
            # to server.check and must not flap because discovery failed.
            self._close_step(
                step, "FAILED", run=run, duration_ms=duration,
                result_json={**(step.result_json or {}), "error": detail},
            )
            return self._fail(run, detail)

        duration = int((time.monotonic() - started) * 1000)

        if self._cancel_requested(run.id):
            # Collection is read-only and already landed; keep the snapshot
            # (it is true data) but let the cancel win the run status.
            self._record_cancel_evidence(
                step, requested_at=run.finished_at, signal_sent=False,
                remote_exit=0, run=run,
            )
            self._close_step(
                step, "SUCCESS", run=run, duration_ms=duration,
                result_json={
                    **(step.result_json or {}),
                    "collected": True,
                    "items": len(result.items),
                },
            )
            self._store_ops_snapshot(
                run,
                status=result.status,
                payload=result.payload(),
                collected_at=result.collected_at,
            )
            self.log(run.id, "cancel arrived after collection finished; snapshot stored")
            return self._cancel_during_step(run, step, signal_sent=False, remote_exit=0)

        self._advance(run, RUN_VERIFYING)
        self._store_ops_snapshot(
            run,
            status=result.status,
            payload=result.payload(),
            collected_at=result.collected_at,
        )
        counts: dict[str, int] = {}
        for item in result.items:
            counts[item.source] = counts.get(item.source, 0) + 1
        # Counts only: item detail carries full command lines, and step
        # results are readable by anyone with task.read.
        self._close_step(
            step, "SUCCESS", run=run, duration_ms=duration, exit_code=0,
            result_json={
                "status": result.status,
                "items": len(result.items),
                "counts": counts,
                "source_errors": sorted(result.errors),
            },
        )
        self.log(
            run.id,
            f"discovered {len(result.items)} ops tasks "
            f"({', '.join(f'{k}={v}' for k, v in sorted(counts.items()))})"
            + (f"; degraded: {', '.join(sorted(result.errors))}" if result.errors else ""),
            step_id=step.id,
        )
        return self._succeed(run, step)

    def _store_ops_snapshot(
        self,
        run: TaskRun,
        *,
        status: str,
        payload: dict[str, Any] | None,
        error_detail: str = "",
        collected_at: dt.datetime | None = None,
    ) -> bool:
        # Snapshot table is API-owned; writing it here is a plain insert,
        # same pattern as ops_server_facts. Fenced: a zombie discovery
        # must not overwrite the snapshot a newer attempt collected.
        now = utcnow()
        with self._fence(run.id, self._expected_attempt(run)) as owned:
            if not owned:
                return False
            return self._insert_ops_snapshot(
                run, status=status, payload=payload,
                error_detail=error_detail, collected_at=collected_at, now=now,
            )

    def _insert_ops_snapshot(
        self,
        run: TaskRun,
        *,
        status: str,
        payload: dict[str, Any] | None,
        error_detail: str,
        collected_at: dt.datetime | None,
        now: dt.datetime,
    ) -> bool:
        self.session.execute(
            text(
                """
                INSERT INTO ops_task_snapshots
                    (server_id, task_id, collected_at, status, payload_json,
                     error_detail, created_at, updated_at)
                VALUES
                    (:server_id, :task_id, :collected_at, :status, :payload,
                     :error_detail, :now, :now)
                """
            ),
            {
                "server_id": run.server_id,
                "task_id": run.task_id,
                "collected_at": (collected_at or now).replace(tzinfo=None),
                "status": status,
                "payload": json.dumps(payload, ensure_ascii=False) if payload else None,
                "error_detail": error_detail[:4000],
                "now": now.replace(tzinfo=None),
            },
        )
        self.session.commit()
        return True

    # ------------------------------------------------------------------
    # Ops operate / logs (运维管理启停与日志)
    # ------------------------------------------------------------------
    def _run_ops_job(self, claimed: ClaimedRun, run: TaskRun) -> RunOutcome:
        """Execute one ``ops.action`` / ``ops.logs`` job.

        Params were built by the API from the discovery snapshot, but they
        are re-validated here as untrusted data: source/action enums, the
        effective target's shape, source/effective consistency (cron can
        never become an operation, whatever the params claim), and — in
        :mod:`shared.ops_actions` — the critical-service list against
        this worker's own allowlist configuration.

        The outcome (including log text) lands in ``ops_action_results``,
        which the API gates by ``ops.operate``/``ops.logs``. Step results
        and task logs carry metadata only, because ``task.read`` holders
        (viewer included) can read those.
        """
        params = dict(claimed.params or {})
        is_logs = claimed.kind == "ops.logs"
        audit_action = "ops.logs" if is_logs else "ops.operate"
        action = str(params.get("action") or ("logs" if is_logs else ""))
        source = str(params.get("source") or "")
        effective_source = str(params.get("effective_source") or "")
        effective_name = str(params.get("effective_name") or "")
        actor_id = params.get("actor_id") if isinstance(params.get("actor_id"), int) else None
        actor_name = str(params.get("actor_name") or "")

        def finish(
            *,
            status: str,
            detail: str,
            output: str = "",
            truncated: bool = False,
            lines_returned: int = 0,
            step: TaskStep | None = None,
            duration: int = 0,
        ) -> RunOutcome:
            # Result + audit + step close in ONE fenced transaction: a
            # zombie whose lease/attempt was taken away writes none of
            # them (previously each committed separately, unfenced, so a
            # stale worker could overwrite the new attempt's result and
            # audit trail after a human retry).
            with self._fence(run.id, self._expected_attempt(run)) as owned:
                if not owned:
                    return RunOutcome(
                        RUN_FAILED, "lease lost; ops result not written"
                    )
                self._store_ops_result(
                    run,
                    kind="logs" if is_logs else "action",
                    source=effective_source or source,
                    raw_name=effective_name or str(params.get("raw_name") or ""),
                    action=action or ("logs" if is_logs else ""),
                    status=status,
                    detail=detail,
                    output=output,
                    truncated=truncated,
                    lines_returned=lines_returned,
                    actor_name=actor_name,
                    _in_fenced_txn=True,
                )
                self._store_ops_audit(
                    run,
                    audit_action=audit_action,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    result=status,
                    detail=detail,
                    snapshot={
                        "server_id": run.server_id,
                        "source": source,
                        "raw_name": str(params.get("raw_name") or ""),
                        "effective_source": effective_source,
                        "effective_name": effective_name,
                        "action": action,
                    },
                    _in_fenced_txn=True,
                )
                if step is not None:
                    self._close_step_in_txn(
                        step,
                        "SUCCESS" if status == "success" else "FAILED",
                        duration_ms=duration,
                        exit_code=0 if status == "success" else 1,
                        # Metadata only — never log text or remote stderr.
                        result_json={
                            "action": action,
                            "source": effective_source,
                            "status": status,
                            "lines_returned": lines_returned,
                            "truncated": truncated,
                        },
                    )
                self.session.commit()
            if status == "success":
                self.log(
                    run.id,
                    f"ops {action} on {effective_name} succeeded",
                    step_id=step.id if step else None,
                )
                if step is not None:
                    return self._succeed(run, step)
                return self._fail(run, "ops job finished without a step")
            # Generic run error: the gated result row carries the detail.
            return self._fail(run, f"ops {action} on {effective_name} {status}; see ops result")

        # -- params re-validation (before any host contact) --------------
        refusal = self._validate_ops_params(
            is_logs=is_logs,
            action=action,
            source=source,
            effective_source=effective_source,
            effective_name=effective_name,
        )
        if refusal:
            return finish(status="denied", detail=refusal)
        refusal = self._recheck_ops_snapshot(
            run, source=source, raw_name=str(params.get("raw_name") or ""),
            effective_source=effective_source, effective_name=effective_name,
        )
        if refusal:
            return finish(status="denied", detail=refusal)

        server = self._load_server(run.server_id)
        if server is None:
            return finish(status="failure", detail=f"server {run.server_id} no longer exists")
        try:
            self._require_active_server(server)
            self._require_verified_host(run, server)
        except RunBlocked as exc:
            return finish(status="failure", detail=redact_text(str(exc)))

        step = self._start_step(
            run,
            step_key="ops_logs" if is_logs else "ops_action",
            action=claimed.kind,
            idempotency_class=IDEMPOTENCY_SAFE if is_logs else IDEMPOTENCY_DESTRUCTIVE,
            params={
                "server_id": run.server_id,
                "source": effective_source,
                "action": action,
            },
        )
        if self._cancel_requested(run.id):
            return self._cancel_during_step(run, step, signal_sent=False, remote_exit=None)

        # Last fence before the remote side effect: if the lease/attempt
        # was taken away while validating, do not restart/stop anything
        # or fetch logs on behalf of a dead attempt.
        if not self._heartbeat(run):
            return RunOutcome(RUN_FAILED, "lease lost before ops action")

        started = time.monotonic()
        try:
            with self._session_to(server) as (ctx, port):
                if is_logs:
                    outcome = fetch_logs(
                        port,
                        ctx,
                        source=effective_source,
                        name=effective_name,
                        lines=int(params.get("lines") or 200),
                        offset=int(params.get("offset") or 0),
                        stream=str(params.get("stream") or "stdout"),
                    )
                    duration = int((time.monotonic() - started) * 1000)
                    return finish(
                        status="success" if outcome.ok else "failure",
                        detail=outcome.detail,
                        output=outcome.text if outcome.ok else "",
                        truncated=outcome.truncated,
                        lines_returned=outcome.lines_returned,
                        step=step,
                        duration=duration,
                    )
                action_outcome = execute_action(
                    port,
                    ctx,
                    source=effective_source,
                    name=effective_name,
                    action=action,
                    allow_critical=self.settings.ops_critical_allowlist(),
                )
                duration = int((time.monotonic() - started) * 1000)
                return finish(
                    status="success" if action_outcome.ok else "failure",
                    detail=action_outcome.detail,
                    step=step,
                    duration=duration,
                )
        except OpsActionRefused as exc:
            duration = int((time.monotonic() - started) * 1000)
            return finish(
                status="denied", detail=str(exc), step=step, duration=duration
            )
        except (RunBlocked, TransportError) as exc:
            duration = int((time.monotonic() - started) * 1000)
            return finish(
                status="failure",
                detail=redact_text(str(exc)),
                step=step,
                duration=duration,
            )

    @staticmethod
    def _validate_ops_params(
        *,
        is_logs: bool,
        action: str,
        source: str,
        effective_source: str,
        effective_name: str,
    ) -> str:
        """Empty string when params are consistent; refusal reason else."""
        if is_logs and action != "logs":
            return f"ops.logs job carries action {action!r}, refusing"
        if not is_logs and action not in ("restart", "stop", "disable", "enable"):
            return f"ops.action job carries unknown action {action!r}, refusing"
        if source == "cron":
            return "cron tasks are read-only; refusing to operate or tail logs"
        if source not in ("systemd", "supervisor", "python"):
            return f"unknown ops source {source!r}, refusing"
        if effective_source not in ("systemd", "supervisor"):
            return f"unknown effective source {effective_source!r}, refusing"
        if source in ("systemd", "supervisor") and effective_source != source:
            return "effective source does not match discovered source, refusing"
        if source == "python" and effective_source != "systemd":
            return "python tasks may only operate through a systemd unit, refusing"
        try:
            validate_target(effective_source, effective_name)
        except OpsActionRefused as exc:
            return str(exc)
        return ""

    def _recheck_ops_snapshot(
        self, run: TaskRun, *, source: str, raw_name: str,
        effective_source: str, effective_name: str,
    ) -> str:
        """Target must still be in this server's latest fresh snapshot.

        Params were resolved at queue time; by execution the service may
        have been removed/repurposed, or the snapshot may have aged past
        the limit while queued. Re-derive the effective target from the
        *latest* snapshot detail and require it to match the params.
        """
        row = self.session.execute(
            text(
                """
                SELECT id, collected_at, payload_json FROM ops_task_snapshots
                 WHERE server_id = :server_id AND status != 'failed'
                 ORDER BY collected_at DESC, id DESC LIMIT 1
                """
            ),
            {"server_id": run.server_id},
        ).mappings().first()
        if row is None:
            return "no discovery snapshot for this server; refresh collection first"
        collected = row["collected_at"]
        if isinstance(collected, str):
            collected = dt.datetime.fromisoformat(collected)
        if collected.tzinfo is None:
            collected = collected.replace(tzinfo=dt.UTC)
        age = (utcnow() - collected).total_seconds()
        if age > self.settings.ops_snapshot_max_age_seconds:
            return (
                "discovery snapshot is stale "
                f"({int(age // 3600)}h old); refresh collection before operating"
            )
        payload = row["payload_json"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        for item in (payload or {}).get("items") or []:
            if not isinstance(item, dict):
                continue
            if item.get("source") == source and item.get("raw_name") == raw_name:
                try:
                    effective = resolve_effective(
                        source, raw_name, dict(item.get("detail") or {})
                    )
                except OpsActionRefused as exc:
                    return str(exc)
                if (effective.source, effective.name) != (
                    effective_source, effective_name
                ):
                    return (
                        "target changed since queueing "
                        f"({effective_source}/{effective_name} -> "
                        f"{effective.source}/{effective.name}); recollect and retry"
                    )
                return ""
        return "target no longer in the latest discovery snapshot; recollect and retry"

    def _store_ops_result(
        self,
        run: TaskRun,
        *,
        kind: str,
        source: str,
        raw_name: str,
        action: str,
        status: str,
        detail: str,
        output: str,
        truncated: bool,
        lines_returned: int,
        actor_name: str,
        _in_fenced_txn: bool = False,
    ) -> bool:
        if not _in_fenced_txn:
            with self._fence(run.id, self._expected_attempt(run)) as owned:
                if not owned:
                    return False
                ok = self._store_ops_result(
                    run, kind=kind, source=source, raw_name=raw_name,
                    action=action, status=status, detail=detail,
                    output=output, truncated=truncated,
                    lines_returned=lines_returned, actor_name=actor_name,
                    _in_fenced_txn=True,
                )
                self.session.commit()
                return ok
        now = utcnow().replace(tzinfo=None)
        # Cap at the shared 256KB log limit in bytes (MEDIUMTEXT holds it;
        # never let an oversized output fail the insert after the action ran).
        encoded = output.encode("utf-8", "replace")
        if len(encoded) > 256 * 1024:
            output = encoded[: 256 * 1024].decode("utf-8", "ignore")
            truncated = True
        # Upsert by task: a retry re-executes the job, so replace the prior
        # outcome instead of colliding with it.
        self.session.execute(
            text("DELETE FROM ops_action_results WHERE task_id = :task_id"),
            {"task_id": run.task_id},
        )
        self.session.execute(
            text(
                """
                INSERT INTO ops_action_results
                    (server_id, task_id, kind, source, raw_name, action,
                     status, detail, output, truncated, lines_returned,
                     actor_name, created_at, updated_at)
                VALUES
                    (:server_id, :task_id, :kind, :source, :raw_name, :action,
                     :status, :detail, :output, :truncated, :lines_returned,
                     :actor_name, :now, :now)
                """
            ),
            {
                "server_id": run.server_id,
                "task_id": run.task_id,
                "kind": kind,
                "source": source[:32],
                "raw_name": raw_name[:512],
                "action": action[:32],
                "status": status,
                "detail": redact_text(detail)[:4000],
                # Log text is the payload the operator asked for; it is
                # byte-capped upstream and gated by ops.logs on read.
                "output": output,
                "truncated": 1 if truncated else 0,
                "lines_returned": lines_returned,
                "actor_name": actor_name[:64],
                "now": now,
            },
        )
        # Caller commits when merging into its fenced transaction.
        return True

    def _store_ops_audit(
        self,
        run: TaskRun,
        *,
        audit_action: str,
        actor_id: int | None,
        actor_name: str,
        result: str,
        detail: str,
        snapshot: dict[str, Any],
        _in_fenced_txn: bool = False,
    ) -> bool:
        if not _in_fenced_txn:
            with self._fence(run.id, self._expected_attempt(run)) as owned:
                if not owned:
                    return False
                ok = self._store_ops_audit(
                    run, audit_action=audit_action, actor_id=actor_id,
                    actor_name=actor_name, result=result, detail=detail,
                    snapshot=snapshot, _in_fenced_txn=True,
                )
                self.session.commit()
                return ok
        # Audit table is API-owned; plain insert, same pattern as the
        # snapshot table. The worker records the executed outcome; the
        # API already recorded the queueing (and any refusal to queue).
        now = utcnow().replace(tzinfo=None)
        scrubbed = redact(snapshot)
        self.session.execute(
            text(
                """
                INSERT INTO ops_audit_logs
                    (actor_id, actor_name, action, target_type, target_id,
                     result, detail, request_id, task_id, snapshot,
                     created_at, updated_at)
                VALUES
                    (:actor_id, :actor_name, :action, 'ops_task', :target_id,
                     :result, :detail, '', :task_id, :snapshot, :now, :now)
                """
            ),
            {
                "actor_id": actor_id,
                "actor_name": actor_name[:128],
                "action": audit_action,
                "target_id": str(run.server_id),
                "result": result,
                "detail": redact_text(detail)[:2000],
                "task_id": run.task_id,
                "snapshot": json.dumps(
                    scrubbed if isinstance(scrubbed, dict) else {"value": scrubbed},
                    ensure_ascii=False,
                ),
                "now": now,
            },
        )
        return True

    # ------------------------------------------------------------------
    # Deployment
    # ------------------------------------------------------------------
    def _run_deploy(self, claimed: ClaimedRun, run: TaskRun) -> RunOutcome:
        """Run the §8.2 plan, and undo the link if the live half fails.

        The rule that matters: every step *before* ``switch_current`` can fail
        without touching what is live, so a failure there just stops. Every
        step from the switch on can leave the host on a release that does not
        work, so those failures put the previous release back first and only
        then report — and the deployment record says ``ROLLED_BACK`` rather
        than ``FAILED``, because those are different facts.

        A first deploy has no previous release and therefore no undo. That is
        surfaced as ``FAILED`` with an explicit note, not as a quiet success.
        """
        params = dict(claimed.params or {})
        raw = dict(params.get("deploy") or {})
        deployment_id = int(params.get("deployment_id") or 0)
        try:
            inputs = inputs_from_mapping(
                raw, secrets=self._load_config_secrets(self._config_ref(params, raw))
            )
        except (ValueError, TypeError) as exc:
            raise RunBlocked(redact_text(str(exc))) from exc

        try:
            plan = build_deploy_plan(inputs)
        except ValueError as exc:
            raise RunBlocked(redact_text(str(exc))) from exc

        server = self._load_server(run.server_id)
        if server is None:
            raise RunBlocked(f"server {run.server_id} no longer exists")
        self._require_active_server(server)
        self._require_verified_host(run, server)
        self._verify_deployment_record(claimed, run, params, inputs)

        # task_id is the *task*, not this run: overwriting it with run.id
        # made every target after the first fail the record check above
        # ("belongs to task <run1>"), so multi-target deploys could never
        # finish.
        self._deployment_started(deployment_id, run.task_id, run=run)
        self.log(
            run.id,
            f"{plan.kind} of release {inputs.release_id} "
            f"({len(plan.steps)} steps) onto {inputs.app_root}",
        )

        with self._session_to(server) as (ctx, port):
            # Defer cancel terminalisation: cancelling after switch_current
            # must restore first, which a CANCELLED run cannot do.
            outcome = self._run_plan_steps(run, plan.steps, ctx, port, defer_cancel=True)

            if outcome is None:
                self._deployment_finished(deployment_id, "SUCCEEDED", run_id=run.id, run=run)
                self.log(run.id, f"release {inputs.release_id} is live")
                return self._succeed(run, self._last_step(run))

            if outcome.cancelled:
                cancelled_index = next(
                    (i for i, s in enumerate(plan.steps)
                     if s.key == outcome.failed_step_key), -1
                )
                # Cancel was honoured *before* the named step ran, so the
                # link flipped only if that step is past switch_current.
                if cancelled_index <= plan.switch_index:
                    self._deployment_finished(
                        deployment_id, "CANCELLED",
                        "cancelled before switch_current; live release untouched",
                        run_id=run.id, run=run
                    )
                    return self._finish_cancel(
                        run, step=None, signal_sent=False, remote_exit=None
                    )
                restore = build_restore_plan(inputs, plan)
                if not restore:
                    detail = (
                        "cancelled after switch_current and there is no previous "
                        "release to restore; host is on the new release"
                    )
                    self.log(run.id, detail, level="error")
                    self._deployment_finished(
                        deployment_id, "FAILED", detail, run_id=run.id, run=run
                    )
                    return self._finish_cancel(
                        run, step=None, signal_sent=False, remote_exit=None
                    )
                self.log(
                    run.id,
                    f"cancelled after switch_current; restoring "
                    f"{plan.restore_release_id} before honouring the cancel",
                    level="warning",
                )
                # Restore ignores the cancel flag: stopping half-restored
                # is exactly the dishonest terminal state this fixes.
                restore_outcome = self._run_plan_steps(
                    run, restore, ctx, port, ignore_cancel=True
                )
                if restore_outcome is not None:
                    detail = (
                        f"cancelled after switch_current; restore did not "
                        f"complete: {restore_outcome.detail}"
                    )
                    self._deployment_finished(
                        deployment_id, "FAILED", detail, run_id=run.id, run=run
                    )
                else:
                    self._deployment_finished(
                        deployment_id, "ROLLED_BACK",
                        f"cancelled after switch_current; restored "
                        f"{plan.restore_release_id}",
                        run_id=run.id, run=run
                    )
                return self._finish_cancel(
                    run, step=None, signal_sent=False, remote_exit=None
                )

            # A step failed. Was it past the point of no return?
            failed_key = outcome.failed_step_key
            failed_index = next(
                (i for i, s in enumerate(plan.steps) if s.key == failed_key), -1
            )
            if failed_index < plan.switch_index:
                # The live release was never touched.
                self._deployment_finished(
                    deployment_id, "FAILED", outcome.detail, run_id=run.id, run=run
                )
                return self._fail(
                    run, outcome.detail, failed_step_key=outcome.failed_step_key
                )

            restore = build_restore_plan(inputs, plan)
            if not restore:
                self.log(
                    run.id,
                    "the link was flipped and there is no previous release to "
                    "put back; the host is on the new release and needs a human",
                    level="error",
                )
                self._deployment_finished(
                    deployment_id, "FAILED", outcome.detail, run_id=run.id, run=run
                )
                return self._fail(
                    run, outcome.detail, failed_step_key=outcome.failed_step_key
                )

            self.log(
                run.id,
                f"restoring release {plan.restore_release_id} after {failed_key} failed",
                level="warning",
            )
            restore_outcome = self._run_plan_steps(
                run, restore, ctx, port, ignore_cancel=True
            )
            if restore_outcome is not None:
                self.log(
                    run.id,
                    f"restore failed too: {restore_outcome.detail}",
                    level="error",
                )
                detail = (
                    f"{outcome.detail}; restore also failed: {restore_outcome.detail}"
                )
                self._deployment_finished(deployment_id, "FAILED", detail, run_id=run.id, run=run)
                return self._fail(
                    run, detail, failed_step_key=outcome.failed_step_key
                )

            self._deployment_finished(
                deployment_id, "ROLLED_BACK", outcome.detail, run_id=run.id, run=run
            )
            return self._fail(
                run,
                f"{outcome.detail}; rolled back to {plan.restore_release_id}",
                failed_step_key=outcome.failed_step_key,
            )

    def _run_template_apply(self, claimed: ClaimedRun, run: TaskRun) -> RunOutcome:
        """Run one published template's plan on one host.

        Deliberately **no restore policy**. ``app.deploy`` can undo itself
        because the release layout leaves it a previous ``current`` to put back;
        a template has no such half-live state. "Un-create the user" or
        "unwrite the config" are separate work with separate permissions, so a
        failure stops at the failing step, says which one, and leaves the
        already-completed steps standing.
        """
        try:
            payload = TemplateApplyParams.model_validate(dict(claimed.params or {}))
        except ValueError as exc:
            raise RunBlocked(redact_text(f"invalid template.apply body: {exc}")) from exc

        server = self._load_server(run.server_id)
        if server is None:
            raise RunBlocked(f"server {run.server_id} no longer exists")
        self._require_active_server(server)
        self._require_verified_host(run, server)
        self._verify_published_template(payload)

        ref = payload.template
        try:
            # The bundle is resolved here, never on the API side: a ref in the
            # task, plaintext only in this process.
            secrets = self._load_config_secrets(payload.config_ref)
            plan = plan_template_apply(
                payload, self._server_field_map(server), secrets=secrets
            )
        except TemplateError as exc:
            raise RunBlocked(redact_text(str(exc))) from exc

        self.log(
            run.id,
            f"applying template {ref.name} {ref.version} "
            f"({len(plan)} steps, checksum {ref.checksum[:12]}) "
            f"onto server {run.server_id}",
        )

        with self._session_to(server) as (ctx, port):
            outcome = self._run_plan_steps(run, plan, ctx, port)

        if outcome is None:
            self.log(run.id, f"template {ref.name} {ref.version} applied")
            return self._succeed(run, self._last_step(run))

        if outcome.cancelled:
            # ``_cancel_before_work`` / ``_cancel_during_step`` already parked
            # the run; only the caller's logging is left to do.
            return outcome

        self.log(
            run.id,
            f"template {ref.name} {ref.version} stopped at {outcome.failed_step_key}",
            level="error",
        )
        return self._fail(
            run, outcome.detail, failed_step_key=outcome.failed_step_key
        )

    def _run_plan_steps(
        self,
        run: TaskRun,
        steps: Sequence[PlanStep],
        ctx: ExecContext,
        port: Any,
        *,
        defer_cancel: bool = False,
        ignore_cancel: bool = False,
    ) -> RunOutcome | None:
        """Run *steps* in order. ``None`` means every one of them succeeded.

        A failure returns a :class:`RunOutcome` **without** touching the run's
        status: the caller may still have an undo to perform, and a run marked
        ``FAILED`` is not one you can keep working in. **The caller must
        therefore transition the run before returning** — a run left in
        ``EXECUTING`` looks live to lease recovery, gets requeued, and the next
        execution collides with the step rows this one already wrote.
        """
        for item in steps:
            if not ignore_cancel and self._cancel_requested(run.id):
                if defer_cancel:
                    # Caller still has undo work; do not terminalise yet.
                    return RunOutcome(
                        RUN_CANCELLED, "cancelled", cancelled=True,
                        failed_step_key=item.key,
                    )
                return self._cancel_before_work(run)

            if not self._heartbeat(run):
                # Someone else's recovery pass took the run. Do not write a
                # terminal status over theirs — just stop working on it.
                return RunOutcome(RUN_FAILED, "lease lost mid-run", failed_step_key=item.key)

            step = self._start_step(
                run,
                step_key=item.key,
                action=item.action,
                idempotency_class=item.idempotency_class,
                params=item.params,
            )

            if not ignore_cancel and self._cancel_requested(run.id):
                if defer_cancel:
                    self._record_cancel_evidence(
                        step, requested_at=run.finished_at,
                        signal_sent=False, remote_exit=None, run=run,
                    )
                    self._close_step(step, "CANCELLED", run=run)
                    return RunOutcome(
                        RUN_CANCELLED, "cancelled", cancelled=True,
                        failed_step_key=item.key,
                    )
                return self._cancel_during_step(
                    run, step, signal_sent=False, remote_exit=None
                )

            started = time.monotonic()
            try:
                action = resolve_action(item.action, port)
                result = action.run(ctx, action.build_params(item.params).model_dump())
            except (TransportError, ValueError) as exc:
                step.duration_ms = int((time.monotonic() - started) * 1000)
                detail = redact_text(str(exc))
                self._finish_step_failed(run, step, detail)
                self.log(run.id, f"{item.key} failed: {detail}", level="error", step_id=step.id)
                return RunOutcome(
                    RUN_FAILED, f"{item.key}: {detail}", failed_step_key=item.key
                )

            step.duration_ms = int((time.monotonic() - started) * 1000)
            if not result.ok:
                detail = redact_text(result.summary or f"{item.action} failed")
                self._finish_step_failed(run, step, detail, result=result)
                self.log(run.id, f"{item.key} failed: {detail}", level="error", step_id=step.id)
                return RunOutcome(
                    RUN_FAILED, f"{item.key}: {detail}", failed_step_key=item.key
                )

            self._finish_step_ok(run, step, result)
            self.log(run.id, f"{item.key}: {result.summary}", step_id=step.id)
        return None

    def _finish_step_ok(self, run: TaskRun, step: TaskStep, result: Any) -> None:
        self._close_step(
            step,
            "SUCCESS",
            run=run,
            exit_code=0,
            duration_ms=step.duration_ms,
            result_json=self._result_snapshot(result),
        )

    def _finish_step_failed(
        self, run: TaskRun, step: TaskStep, detail: str, *, result: Any = None
    ) -> None:
        self._close_step(
            step,
            "FAILED",
            run=run,
            duration_ms=step.duration_ms,
            result_json={
                **(self._result_snapshot(result) if result is not None else {}),
                "error": detail,
            },
        )

    def _result_snapshot(self, result: Any) -> dict[str, Any]:
        """``ActionResult`` → ``result_json``, redacted on the way in.

        The summary and every argv element go through :func:`redact_text`, and
        ``data`` through :func:`redact`. This is the last place the result is
        still structured, so it is the last place that can strip something
        before it becomes a database column.
        """
        data = redact(dict(getattr(result, "data", None) or {}))
        payload: dict[str, Any] = {
            **(data if isinstance(data, dict) else {"value": data}),
            "ok": bool(getattr(result, "ok", False)),
            "changed": bool(getattr(result, "changed", False)),
            "summary": redact_text(str(getattr(result, "summary", "") or "")),
            "argv": [redact_text(str(a)) for a in (getattr(result, "argv", ()) or ())],
        }
        return payload

    def _last_step(self, run: TaskRun) -> TaskStep:
        return self.session.scalars(
            select(TaskStep)
            .where(TaskStep.run_id == run.id)
            .order_by(TaskStep.id.desc())
            .limit(1)
        ).one()


    # -- execution-time re-verification (raw SQL; ORM models live in the API) --
    def _verify_published_template(self, payload: TemplateApplyParams) -> None:
        """The task body must be the catalog's published body, byte for byte.

        The API rebuilds params from the catalog, but a task row is just a
        row: anything that can write one (or an old queued row from before
        the API gate existed) must not be able to hand the worker a
        self-authored spec under a published name. Status may be PUBLISHED
        or DEPRECATED (queued before deprecation); the checksum, spec and
        inputs schema must equal the catalog row's.
        """
        ref = payload.template
        row = self.session.execute(
            text(
                """
                SELECT v.status, v.checksum, v.spec_json, v.inputs_schema_json
                  FROM ops_template_versions v
                  JOIN ops_templates t ON t.id = v.template_id
                 WHERE t.name = :name AND v.version = :version
                """
            ),
            {"name": ref.name, "version": ref.version},
        ).mappings().first()
        if row is None:
            raise RunBlocked(
                f"template {ref.name!r} {ref.version!r} is not in the catalog; "
                "refusing to run a body the catalog never published"
            )
        if row["status"] not in ("PUBLISHED", "DEPRECATED"):
            raise RunBlocked(
                f"template {ref.name!r} {ref.version!r} is {row['status']}; "
                "only a published version may run"
            )
        if str(row["checksum"]) != ref.checksum:
            raise RunBlocked(
                f"template {ref.name!r} {ref.version!r} checksum does not match "
                "the catalog; refusing to run"
            )
        catalog_spec = row["spec_json"]
        catalog_schema = row["inputs_schema_json"]
        if isinstance(catalog_spec, str):
            catalog_spec = json.loads(catalog_spec)
        if isinstance(catalog_schema, str):
            catalog_schema = json.loads(catalog_schema)
        # Both sides normalised the same way: the catalog row holds the raw
        # parsed YAML (lists, omitted defaults), the payload a validated
        # model (tuples, defaults filled). Comparing raw to normalised would
        # refuse every legitimate run.
        try:
            catalog_normalised = TemplateSpec.model_validate(
                dict(catalog_spec or {})
            ).model_dump(mode="json")
        except Exception:
            catalog_normalised = None
        if catalog_normalised != payload.spec.model_dump(mode="json"):
            raise RunBlocked(
                f"template {ref.name!r} {ref.version!r} spec does not match "
                "the catalog body; refusing to run"
            )
        if dict(catalog_schema or {}) != dict(payload.inputs_schema):
            raise RunBlocked(
                f"template {ref.name!r} {ref.version!r} inputs schema does not "
                "match the catalog body; refusing to run"
            )

    def _verify_deployment_record(
        self, claimed: ClaimedRun, run: TaskRun, params: dict[str, Any], inputs: Any
    ) -> None:
        """A deploy task must be the task its deployment record points at.

        ``deployment_id``/``config_ref`` in a hand-built task used to be taken
        on faith, which let a forged task borrow another environment's secret
        bundle. The record must exist, name this task, agree on kind and
        release, and the config_ref must be the environment's own.
        """
        deployment_id = int(params.get("deployment_id") or 0)
        if not deployment_id:
            raise RunBlocked("deploy task carries no deployment_id; refusing to run")
        row = self.session.execute(
            text(
                """
                SELECT d.kind, d.release_id, d.task_id, e.config_ref
                  FROM ops_deployments d
                  JOIN ops_app_environments e ON e.id = d.environment_id
                 WHERE d.id = :id
                """
            ),
            {"id": deployment_id},
        ).mappings().first()
        if row is None:
            raise RunBlocked(f"deployment {deployment_id} does not exist; refusing to run")
        if row["task_id"] is not None and int(row["task_id"]) != int(run.task_id):
            raise RunBlocked(
                f"deployment {deployment_id} belongs to task {row['task_id']}, "
                f"not task {run.task_id}; refusing to run"
            )
        expected_kind = "ROLLBACK" if claimed.kind == "app.rollback" else "DEPLOY"
        if str(row["kind"]) != expected_kind:
            raise RunBlocked(
                f"deployment {deployment_id} is a {row['kind']}, not a {expected_kind}"
            )
        if str(row["release_id"]) != str(inputs.release_id):
            raise RunBlocked(
                f"deployment {deployment_id} release {row['release_id']!r} does not "
                f"match the task release {inputs.release_id!r}"
            )
        task_ref = self._config_ref(params, dict(params.get("deploy") or {}))
        if task_ref != str(row["config_ref"] or ""):
            raise RunBlocked(
                "config_ref does not match the deployment environment; refusing to run"
            )

    # -- deployment record (raw SQL: the ORM models live in the API) ------
    @staticmethod
    def _config_ref(params: dict[str, Any], deploy: dict[str, Any]) -> str:
        """Where the environment's secret reference lives.

        On the task params, next to ``deploy`` — the API writes it there, and
        the deploy mapping itself is the public half. A ref inside ``deploy``
        is accepted too so a hand-built task does not silently deploy with an
        empty env.
        """
        return str(params.get("config_ref") or deploy.get("config_ref") or "")

    def _load_config_secrets(self, ref: str) -> dict[str, str]:
        """Resolve ``config_ref`` into the env entries the host needs.

        The reference is on the task; the values never are. Same split as the
        SSH private key, for the same reason.
        """
        if not ref:
            return {}
        cred_row = self.session.execute(
            text(
                "SELECT payload_encrypted, status, kind FROM ops_credentials "
                "WHERE secret_ref = :ref"
            ),
            {"ref": ref},
        ).mappings().first()
        if cred_row is not None and cred_row["status"] != "active":
            raise RunBlocked(f"config_ref {ref!r} points at a retired credential")
        # Defence in depth behind the API's require_config_ref: a
        # hand-built or replayed old task must not borrow an SSH key or
        # password credential as a config bundle. Only env_file bundles
        # (mirrors backend CONFIG_REF_KINDS) may resolve here.
        if cred_row is not None and cred_row["kind"] != "env_file":
            raise RunBlocked(
                f"config_ref {ref!r} points at a {cred_row['kind']!r} credential, "
                "not an env_file bundle; refusing to use it as config"
            )
        payload = str(cred_row["payload_encrypted"]) if cred_row else None
        if not payload:
            raise RunBlocked(f"config_ref {ref!r} does not resolve to a stored secret")
        plaintext = decrypt_secret(str(payload))
        try:
            decoded = json.loads(plaintext)
        except ValueError as exc:
            raise RunBlocked(f"config_ref {ref!r} is not a JSON object") from exc
        if not isinstance(decoded, dict):
            raise RunBlocked(f"config_ref {ref!r} is not a JSON object")
        out: dict[str, str] = {}
        for key, value in decoded.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise RunBlocked(f"config_ref {ref!r} must map strings to strings")
            out[key] = value
        return out

    def _deployment_started(
        self, deployment_id: int, task_id: int, *, run: TaskRun | None = None
    ) -> None:
        if not deployment_id:
            return
        if run is not None:
            # Fence first, in the same transaction as the update below:
            # a zombie must not re-open (and re-block) a deployment
            # record for an attempt it no longer owns.
            with self._fence(run.id, self._expected_attempt(run)) as owned:
                if not owned:
                    raise RunBlocked("lease lost before deployment start")
                self._deployment_started_in_txn(deployment_id, task_id)
            return
        self._deployment_started_in_txn(deployment_id, task_id)

    def _deployment_started_in_txn(self, deployment_id: int, task_id: int) -> None:
        # PENDING -> RUNNING for the first target; RUNNING stays RUNNING
        # for later targets of the same task. A retried task re-opens the
        # record to PENDING in the API, but accept the terminal failure
        # states too so a retry that slipped past that still runs (and
        # re-blocks the environment) instead of deploying "off the books".
        # SUCCEEDED is never re-opened here. task_id only ever fills a
        # NULL or re-states the same task — never another task's id.
        try:
            self.session.execute(
                text(
                    """
                    UPDATE ops_deployments
                       SET status = 'RUNNING',
                           task_id = :tid,
                           started_at = COALESCE(started_at, :now),
                           finished_at = NULL,
                           updated_at = :now
                     WHERE id = :id
                       AND status IN ('PENDING', 'RUNNING', 'FAILED', 'CANCELLED',
                                      'ROLLED_BACK')
                       AND (task_id IS NULL OR task_id = :tid)
                    """
                ),
                {
                    "id": deployment_id,
                    "tid": task_id,
                    "now": utcnow().replace(tzinfo=None),
                },
            )
            self.session.commit()
        except IntegrityError as exc:
            # Re-opening a terminal record collided with the
            # active-environment mutex: another deployment is live on
            # this environment, so this one must not start.
            self.session.rollback()
            raise RunBlocked(
                "another deployment is active on this environment; "
                "refusing to start"
            ) from exc

    def _deployment_finished(
        self,
        deployment_id: int,
        status: str,
        detail: str = "",
        *,
        run_id: int | None = None,
        run: TaskRun | None = None,
    ) -> bool:
        """Settle the deployment record, aggregating across targets.

        One deployment record can cover several runs (one per target
        server). The record may only go terminal when *every* run of its
        task is terminal — otherwise the first target to finish would
        unblock the environment while others are still deploying, and
        the last target would overwrite the first one's verdict. The
        final status is folded from all runs: any failure fails the
        record (``ROLLED_BACK`` only when this run rolled back and no
        other target failed outright), then cancellation, then success.

        ``run_id`` names the run reporting in; it may not be terminal in
        the database yet (``_run_deploy`` reports before ``_fail``), so
        its desired *status* stands in for its row. Returns True when
        the record was settled now.
        """
        if not deployment_id:
            return False
        if run is not None:
            # Settle fence, same transaction as the record update: the
            # reporting run must be ours-and-active, or settleable-
            # terminal (never UNKNOWN) with our attempt and no other
            # owner. A zombie from an older attempt — or the zombie
            # whose attempt recovery parked in UNKNOWN — settles nothing.
            with self._fence(
                run.id, self._expected_attempt(run), settle=True
            ) as owned:
                if not owned:
                    return False
                return self._deployment_finished_in_txn(
                    deployment_id, status, detail, run_id=run_id
                )
        return self._deployment_finished_in_txn(
            deployment_id, status, detail, run_id=run_id
        )

    def _deployment_finished_in_txn(
        self,
        deployment_id: int,
        status: str,
        detail: str = "",
        *,
        run_id: int | None = None,
    ) -> bool:
        # Lock the record row (MySQL) so two targets settling at once
        # fold one at a time instead of overwriting each other.
        lock = (
            " FOR UPDATE"
            if self.session.get_bind().dialect.name == "mysql"
            else ""
        )
        row = self.session.execute(
            # lock is one of two constants chosen by dialect, never input.
            text(
                "SELECT status, task_id FROM ops_deployments WHERE id = :id"  # noqa: S608
                + lock
            ),
            {"id": deployment_id},
        ).mappings().first()
        if row is None or row["status"] not in ("PENDING", "RUNNING"):
            # Already terminal: a stale worker must not overwrite it.
            self.session.rollback()
            return False

        task_id: Any = row["task_id"]
        statuses: list[str] = []
        if run_id is not None:
            # The reporting run is excluded from the fold below (its
            # claimed verdict stands in while it is still active), but
            # an UNKNOWN reporting run must block settlement, not be
            # silently replaced by that claim. Checked here as well as
            # in the settle fence so no caller can settle past a human
            # verdict by reaching this transaction unfenced.
            reporting: Any = self.session.execute(
                text("SELECT status FROM ops_task_runs WHERE id = :rid"),
                {"rid": int(run_id)},
            ).scalar_one_or_none()
            if reporting is not None and str(reporting) == RUN_UNKNOWN:
                statuses.append(RUN_UNKNOWN)
        if task_id is not None:
            for other_id, other_status in self.session.execute(
                text(
                    "SELECT id, status FROM ops_task_runs WHERE task_id = :tid"
                ),
                {"tid": int(task_id)},
            ).fetchall():
                if run_id is not None and int(other_id) == int(run_id):
                    continue
                statuses.append(str(other_status))
        # This run's verdict, in run vocabulary.
        statuses.append(
            {
                "SUCCEEDED": RUN_SUCCESS,
                "FAILED": RUN_FAILED,
                "ROLLED_BACK": RUN_FAILED,
                "CANCELLED": RUN_CANCELLED,
            }.get(status, RUN_FAILED)
        )

        if any(s not in RUN_SETTLEABLE for s in statuses):
            # Other targets still in flight (or a run awaiting a human
            # verdict on UNKNOWN): stay RUNNING and keep blocking the
            # environment.
            self.session.execute(
                text(
                    """
                    UPDATE ops_deployments
                       SET status = 'RUNNING', updated_at = :now
                     WHERE id = :id AND status IN ('PENDING', 'RUNNING')
                    """
                ),
                {"id": deployment_id, "now": utcnow().replace(tzinfo=None)},
            )
            self.session.commit()
            return False

        if all(s == RUN_SUCCESS for s in statuses):
            final = "SUCCEEDED"
        elif any(s == RUN_FAILED for s in statuses):
            # ROLLED_BACK is this run's specific story; if another target
            # failed without rolling back, the record is a plain failure.
            others_failed = any(
                s == RUN_FAILED for s in statuses[:-1]
            )
            final = status if status == "ROLLED_BACK" and not others_failed else "FAILED"
        else:
            final = "CANCELLED"

        result = self.session.execute(
            text(
                """
                UPDATE ops_deployments
                   SET status = :status,
                       error_detail = :detail,
                       finished_at = :now,
                       updated_at = :now
                 WHERE id = :id AND status IN ('PENDING', 'RUNNING')
                """
            ),
            {"id": deployment_id, "status": final, "detail": detail[:512],
             "now": utcnow().replace(tzinfo=None)},
        )
        self.session.commit()
        return int(getattr(result, "rowcount", 0) or 0) == 1

    # ------------------------------------------------------------------
    # Step helpers
    # ------------------------------------------------------------------
    def _open_attempt(self, run: TaskRun) -> None:
        """Advance ``run.attempt`` past anything already recorded for this run.

        ``claim_runs`` and ``apply_recovery`` deliberately leave ``attempt``
        alone: the bump belongs to the worker that actually re-executes, so a
        crash between requeue and re-claim cannot skip a number. Steps are
        unique on ``(run_id, step_key, attempt)``, so re-running at the number a
        dead worker used would collide with rows it already wrote — and the
        resulting ``IntegrityError`` poisons the session and the run for good.
        """
        used = self.session.scalar(
            select(func.max(TaskStep.attempt)).where(TaskStep.run_id == run.id)
        )
        if used is not None and int(used) >= int(run.attempt):
            new_attempt = int(used) + 1
            result = self.session.execute(
                update(TaskRun)
                .where(
                    TaskRun.id == run.id,
                    TaskRun.lease_owner == self.worker_id,
                    TaskRun.attempt == int(run.attempt),
                    TaskRun.status.in_(sorted(RUN_ACTIVE)),
                )
                .values(attempt=new_attempt)
            )
            if int(getattr(result, "rowcount", 0) or 0) != 1:
                self.session.rollback()
                raise RunBlocked("lease lost before execution")
            self.session.commit()
            run.attempt = new_attempt
            self._attempt = new_attempt

    def _heartbeat(self, run: TaskRun) -> bool:
        """Push the lease out mid-run. False means we no longer own the run.

        A deploy runs for minutes and ``lease_seconds`` is tens of seconds.
        Without this the lease lapses while this worker is still busy, recovery
        treats the run as orphaned, and a second execution writes the same step
        rows as the first. ``renew_leases`` only updates rows we still own, so a
        drop is a real loss rather than a clock quirk — stop, and let whoever
        holds it now finish the job.
        """
        if self._lease_lost.is_set():
            return False
        attempt = self._expected_attempt(run)
        renewed = renew_leases(
            self.session,
            owner=self.worker_id,
            run_ids=[run.id],
            lease_seconds=self.settings.lease_seconds,
            attempts={run.id: attempt} if attempt is not None else None,
        )
        return renewed == 1

    def _start_step(
        self,
        run: TaskRun,
        *,
        step_key: str,
        action: str,
        idempotency_class: str,
        params: dict[str, Any],
    ) -> TaskStep:
        attempt = self._expected_attempt(run)
        step = TaskStep(
            run_id=run.id,
            step_key=step_key,
            attempt=attempt if attempt is not None else run.attempt,
            action=action,
            status="RUNNING",
            idempotency_class=idempotency_class,
            # What we persist, not what we run: a rendered env file or unit is
            # exactly where a deployment puts a secret, and params_json is a
            # column the task API hands back to anyone with task.read.
            params_json=redact_params(params),
            started_at=utcnow(),
        )
        with self._fence(run.id, attempt) as owned:
            if not owned:
                raise RunBlocked("lease lost before step start")
            self.session.add(step)
            self.session.commit()
        return step

    def _store_facts(
        self,
        run: TaskRun,
        step: TaskStep,
        facts: Any,
        *,
        duration: int,
    ) -> None:
        raw = dict(facts.raw or {})
        scrubbed = redact(raw)
        closed = self._close_step(
            step,
            "SUCCESS",
            run=run,
            duration_ms=duration,
            exit_code=0,
            result_json={
                "os_name": facts.os_name,
                "os_version": facts.os_version,
                "arch": facts.arch,
                "cpu_count": facts.cpu_count,
                "memory_total_mb": facts.memory_total_mb,
                "disk_total_gb": facts.disk_total_gb,
            },
        )
        if not closed:
            # Recovery already closed this step; do not write a snapshot
            # on behalf of a run we no longer own.
            return
        clean = scrubbed if isinstance(scrubbed, dict) else {}
        self._persist_facts_snapshot(run, facts, raw=clean)

    def _note_check(self, run: TaskRun, status: str, detail: str) -> bool:
        """Mirror a failed check onto the server row.

        The API no longer runs the check, so nothing else updates
        ``last_check_*``. Keep the column honest for the server list instead of
        leaving the last success frozen on screen while the host is down.
        Fenced: a zombie must not flap ``last_check_*`` over the verdict
        of the attempt that replaced it.
        """
        with self._fence(run.id, self._expected_attempt(run)) as owned:
            if not owned:
                return False
            return self._note_check_in_txn(run, status, detail)

    def _note_check_in_txn(self, run: TaskRun, status: str, detail: str) -> bool:
        self.session.execute(
            text(
                """
                UPDATE ops_servers
                   SET last_check_at = :now,
                       last_check_status = :status,
                       last_check_detail = :detail,
                       updated_at = :now
                 WHERE id = :server_id
                """
            ),
            {
                "server_id": run.server_id,
                "status": status,
                "detail": detail[:4000],
                "now": utcnow().replace(tzinfo=None),
            },
        )
        self.session.commit()
        return True

    def _persist_facts_snapshot(self, run: TaskRun, facts: Any, *, raw: dict[str, Any]) -> bool:
        # Facts live in the inventory table the API owns. Writing it here is a
        # plain insert — no API imports, same schema. Fenced like every
        # other side effect.
        server_id = run.server_id
        with self._fence(run.id, self._expected_attempt(run)) as owned:
            if not owned:
                return False
            return self._insert_facts_snapshot(server_id, facts, raw=raw)

    def _insert_facts_snapshot(
        self, server_id: int, facts: Any, *, raw: dict[str, Any]
    ) -> bool:
        self.session.execute(
            text(
                """
                INSERT INTO ops_server_facts
                    (server_id, os_name, os_version, kernel, arch, cpu_count, cpu_model,
                     memory_total_mb, memory_available_mb, disk_total_gb, disk_available_gb,
                     collected_at, raw_json, created_at, updated_at)
                VALUES
                    (:server_id, :os_name, :os_version, :kernel, :arch, :cpu_count, :cpu_model,
                     :mem_t, :mem_a, :disk_t, :disk_a, :collected_at, :raw, :now, :now)
                """
            ),
            {
                "server_id": server_id,
                "os_name": facts.os_name,
                "os_version": facts.os_version,
                "kernel": facts.kernel,
                "arch": facts.arch,
                "cpu_count": facts.cpu_count,
                "cpu_model": facts.cpu_model,
                "mem_t": facts.memory_total_mb,
                "mem_a": facts.memory_available_mb,
                "disk_t": float(facts.disk_total_gb),
                "disk_a": float(facts.disk_available_gb),
                "collected_at": facts.collected_at or utcnow().replace(tzinfo=None),
                "raw": json.dumps(raw, default=str),
                "now": utcnow().replace(tzinfo=None),
            },
        )
        self.session.execute(
            text(
                """
                UPDATE ops_servers
                   SET last_check_at = :now,
                       last_check_status = 'ok',
                       last_check_detail = :detail,
                       updated_at = :now
                 WHERE id = :server_id
                """
            ),
            {
                "server_id": server_id,
                "now": utcnow().replace(tzinfo=None),
                "detail": f"{facts.os_name} {facts.os_version} / {facts.arch}",
            },
        )
        self.session.commit()
        return True

    # ------------------------------------------------------------------
    # Terminal transitions (fenced on lease ownership)
    # ------------------------------------------------------------------
    def _transition_run(
        self, run: TaskRun, status: str, **values: Any
    ) -> bool:
        """Move *run* to *status* only if we still hold its lease.

        The check and the write are a single conditional UPDATE keyed on
        ``lease_owner`` and the status we just re-read. If recovery (or a
        human verdict) settled the run while a step was running, this
        matches zero rows and the settled state stands — a stale worker
        must never overwrite it with its own late verdict.
        """
        # Capture the attempt we are executing as *before* expire():
        # after a retry the row carries the new attempt, and keying the
        # update on the re-read value would let a zombie settle the new
        # attempt when the same worker_id re-claimed it.
        attempt = self._expected_attempt(run)
        self.session.expire(run)
        current = run.status
        if current == status:
            return (
                run.lease_owner == self.worker_id
                and (attempt is None or int(run.attempt) == attempt)
            )
        try:
            ensure_run_transition(current, status)
        except ValueError:
            # Already terminal / UNKNOWN / otherwise settled elsewhere.
            self.session.rollback()
            return False
        conditions = [
            TaskRun.id == run.id,
            TaskRun.lease_owner == self.worker_id,
            TaskRun.status == current,
        ]
        if attempt is not None:
            conditions.append(TaskRun.attempt == attempt)
        result = self.session.execute(
            update(TaskRun).where(*conditions).values(status=status, **values)
        )
        self.session.commit()
        if int(getattr(result, "rowcount", 0) or 0) != 1:
            self.session.expire(run)
            return False
        run.status = status
        for key, value in values.items():
            setattr(run, key, value)
        return True

    def _close_step_in_txn(
        self, step: TaskStep, status: str, **values: Any
    ) -> bool:
        """Conditional step close inside the caller's fenced transaction."""
        result = self.session.execute(
            update(TaskStep)
            .where(TaskStep.id == step.id, TaskStep.status == "RUNNING")
            .values(status=status, finished_at=utcnow(), **values)
        )
        if int(getattr(result, "rowcount", 0) or 0) != 1:
            return False
        step.status = status
        return True

    def _close_step(
        self, step: TaskStep, status: str, *, run: TaskRun | None = None, **values: Any
    ) -> bool:
        """Close a step only while it is RUNNING and we hold the lease."""
        run_id = int(run.id) if run is not None else int(step.run_id)
        with self._fence(run_id, self._expected_attempt(run)) as owned:
            if not owned:
                return False
            closed = self._close_step_in_txn(step, status, **values)
            self.session.commit()
        if not closed:
            self.session.expire(step)
        return closed

    def _advance(self, run: TaskRun, status: str) -> bool:
        return self._transition_run(run, status)

    def _succeed(self, run: TaskRun, step: TaskStep) -> RunOutcome:
        now = utcnow()
        # Step close + log are fenced side effects: they must land while
        # the run is still active and ours, i.e. before the terminal
        # transition releases the lease.
        self._close_step(step, "SUCCESS", run=run)
        self.log(run.id, "run succeeded")
        if not self._transition_run(
            run,
            RUN_SUCCESS,
            finished_at=now,
            lease_owner="",
            lease_expires_at=None,
        ):
            return RunOutcome(
                RUN_FAILED, "lease lost; terminal state not written"
            )
        return RunOutcome(RUN_SUCCESS)

    def _fail(
        self,
        run: TaskRun,
        detail: str,
        *,
        failed_step_key: str = "",
    ) -> RunOutcome:
        self.log(run.id, f"run failed: {detail}", level="error")
        if not self._transition_run(
            run,
            RUN_FAILED,
            finished_at=utcnow(),
            lease_owner="",
            lease_expires_at=None,
            error_detail=detail[:8000],
        ):
            return RunOutcome(
                RUN_FAILED,
                "lease lost; terminal state not written",
                failed_step_key=failed_step_key,
            )
        return RunOutcome(RUN_FAILED, detail, failed_step_key=failed_step_key)

    def _fail_step(self, run: TaskRun, step: TaskStep, detail: str) -> RunOutcome:
        self._close_step(
            step,
            "FAILED",
            run=run,
            result_json={**(step.result_json or {}), "error": detail},
        )
        self._note_check(run, "failed", detail)
        return self._fail(run, detail)

    def _cancel_before_work(self, run: TaskRun) -> RunOutcome:
        self.log(run.id, "cancel requested before any step ran")
        return self._finish_cancel(run, step=None, signal_sent=False, remote_exit=None)

    def _cancel_during_step(
        self,
        run: TaskRun,
        step: TaskStep,
        *,
        signal_sent: bool,
        remote_exit: int | None,
    ) -> RunOutcome:
        return self._finish_cancel(
            run, step=step, signal_sent=signal_sent, remote_exit=remote_exit
        )

    def _finish_cancel(
        self,
        run: TaskRun,
        *,
        step: TaskStep | None,
        signal_sent: bool,
        remote_exit: int | None,
    ) -> RunOutcome:
        """Stop the run **with evidence**, then mark it cancelled.

        Changing only the status column would leave no way to tell a clean
        stop from a worker that just gave up.
        """
        if step is not None and step.status == "RUNNING":
            self._record_cancel_evidence(
                step,
                requested_at=run.finished_at,
                signal_sent=signal_sent,
                remote_exit=remote_exit,
                run=run,
            )
            self._close_step(step, "CANCELLED", run=run)

        self.session.expire(run)
        # An in-flight run stops by way of CANCELLING; one that never
        # started goes straight out.
        if run.status not in (RUN_CANCELLING, RUN_WAITING) and not (
            self._transition_run(run, RUN_CANCELLING)
        ):
            return RunOutcome(RUN_FAILED, "lease lost; terminal state not written")
        self.log(
            run.id,
            f"cancelled: remote_signal_sent={signal_sent} "
            f"remote_exit_after_signal={remote_exit}",
        )
        if not self._transition_run(
            run,
            RUN_CANCELLED,
            finished_at=utcnow(),
            lease_owner="",
            lease_expires_at=None,
            error_detail="cancelled by operator",
        ):
            return RunOutcome(
                RUN_FAILED, "lease lost; terminal state not written"
            )
        return RunOutcome(RUN_CANCELLED, "cancelled", cancelled=True)

    # ------------------------------------------------------------------
    # Lookups (raw SQL — the ORM models live in the API package)
    # ------------------------------------------------------------------
    def _load_server(self, server_id: int) -> dict[str, Any] | None:
        row = self.session.execute(
            text(
                """
                SELECT id, name, hostname, port, ssh_user, credential_id, status,
                       host_key_state, host_key_fingerprint
                  FROM ops_servers
                 WHERE id = :id
                """
            ),
            {"id": server_id},
        ).mappings().first()
        return dict(row) if row is not None else None

    @staticmethod
    def _server_field_map(server: dict[str, Any]) -> dict[str, Any]:
        """The ``{{ server.x }}`` names a template may read from this host.

        Whitelist, not passthrough: ``credential_id`` and
        ``host_key_fingerprint`` are in the same row and a template must not be
        able to name them. ``shared.templates.SERVER_VALUE_KEYS`` is the
        declared set, and a name outside it is already refused at template load.
        """
        return {
            key: server[key]
            for key in SERVER_VALUE_KEYS
            if key in server and server[key] is not None
        }

    def _load_credential_payload(self, credential_id: int) -> str:
        # `scalar_one_or_none` on a bare `text()` clause infers `None`; the
        # annotation keeps the empty-payload branch honest to the type checker.
        row = self.session.execute(
            text(
                "SELECT payload_encrypted, status, kind FROM ops_credentials "
                "WHERE id = :id"
            ),
            {"id": credential_id},
        ).mappings().first()
        if row is None or not row["payload_encrypted"]:
            raise CryptoError(f"credential {credential_id} has no stored payload")
        if row["status"] != "active":
            raise CryptoError(f"credential {credential_id} is retired")
        if row["kind"] != "ssh_key":
            raise CryptoError(
                f"credential {credential_id} is of kind {row['kind']!r}, not ssh_key"
            )
        return str(row["payload_encrypted"])

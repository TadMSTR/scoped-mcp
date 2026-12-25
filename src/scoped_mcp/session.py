"""Session attribution — tie a tool call to the run that launched the agent.

The session registry (``registry_db``) keys everything on ``sessions.session_id``.
That id is the **run id** that ``task-dispatcher`` mints per launch
(``uuid.uuid4()``) and injects into the launched agent's environment as
``FORGE_RUN_ID``. This module is how that id reaches scoped-mcp.

Why a header and not ``os.environ``
-----------------------------------
Under the deployed HTTP transport, scoped-mcp is **not** a per-session process.
``run-scoped-mcp-http.sh`` starts one long-lived PM2 process per agent, at boot,
which then serves every run that agent ever performs. ``FORGE_RUN_ID`` lives in
the environment of the ``claude`` CLI child, on the far side of a TCP socket —
reading ``os.environ`` here would find nothing, forever.

So the CLI forwards it per-request: each agent's ``.mcp.json`` sets

    "headers": {"X-Forge-Run-Id": "${FORGE_RUN_ID}",
                "X-Forge-Task-Id": "${FORGE_TASK_ID}"}

and the CLI interpolates those from the child environment, the same mechanism
``SCOPED_MCP_BEARER_TOKEN`` already rides. The ``os.environ`` fallback below is
kept for the stdio transport, where the broker *is* per-session and does inherit
the variable.

Validation is a security control, not tidiness
----------------------------------------------
**When the variable is unset the CLI sends the literal string
``${FORGE_RUN_ID}``** — not an empty header, not an absent one. Measured, not
assumed. Without the UUID check below, every interactive (non-dispatcher)
session would register one shared ``sessions`` row literally named
``${FORGE_RUN_ID}`` and every interactive approval would join to it. That turns
"unknown" into "known and wrong" in an audit column, which is exactly what the
build plan forbids for the historical backfill. ``run-steward.sh`` already
UUID-validates the same value before exporting it; this matches that.

An id that does not validate means **no launcher-minted identity**. Register
nothing, attribute nothing, leave the column NULL. Never invent an id: a
self-generated UUID is indistinguishable in the table from a real one while
carrying none of the guarantee, which converts an audit control into
self-attestation.

What is and is not trusted
--------------------------
``agent_id`` is **never** taken from a header. It stays the broker's own
``AGENT_ID`` — root-controlled via the manifest, pinned by a per-agent port and
bearer token — so *who acted* remains non-spoofable. Only the session
*correlation* rides the header.

A well-formed UUID is not proof of ownership, so a run id is **bound to the
launch record** before anything uses it. The
dispatcher writes ``<agent>-<task_id[:8]>.json`` for every launch, holding
``agent``, ``run_id`` and ``task_id``, where ``agent`` is the agent *type* (the
manifest's ``agent_type``, e.g. ``developer``), not the broker's ``AGENT_ID``
(``developer-01``). A run id is accepted only when the record named by this
broker's agent type and the task id holds exactly that type and the two header
values (ids compared in canonical lower case). Anything else is
*unbound* and stores NULL, exactly like an interactive session: no task id, no
record, an unreadable record (``eacces``, reported apart from ``missing``), a
record that is not a regular file, an oversized or malformed record, or a
mismatch. A miss is never cached, because the dispatcher writes the record after
``Popen`` and a session's first call can beat it.

The owner guard stays as the second half: a bound id whose row belongs to
another agent still lands as NULL. Every sink that records a run id (the audit
record, the OTel span, the upstream ``X-Forge-Run-Id`` header) reads the one
per-call verdict through :func:`call_identity`, so none of them records an id
this module refused.

Binding by type means any broker of that type could bind the run. Forge runs
one broker per agent type.

**Residual.** The records directory is writable by the same OS user, so an agent
can still forge or overwrite a record. Binding turns "read an id and send it"
into a tamper in the dispatcher's directory. Closing it needs a separate OS user
per agent. See ``docs/threat-model.md``, forwarded correlation ids.

Fail-open, like everything else in the registry path: any failure here is
logged and swallowed. Attribution is a paper trail and must never block a tool
call.
"""

from __future__ import annotations

import contextlib
import contextvars
import errno
import json
import os
import re
import stat
import time
from collections import OrderedDict
from pathlib import Path

import structlog

_log = structlog.get_logger("ops")

# Header names are matched case-insensitively; Starlette's Headers mapping is
# already case-insensitive, and these are the lowercase forms on the wire.
RUN_ID_HEADER = "x-forge-run-id"
TASK_ID_HEADER = "x-forge-task-id"

# Canonical dashed UUID. Deliberately strict: the whole point is to reject the
# literal "${FORGE_RUN_ID}" an interactive session sends, along with empty
# values and anything else that is not a launcher-minted id.
_UUID_RE = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)

# Where task-dispatcher writes its launch records: forge's path, expanded for the
# broker's own user. The manifest's ``session.launch_records_dir`` overrides it.
DEFAULT_LAUNCH_RECORDS_DIR = "~/.claude/comms/artifacts/task-launches"

# A real record is well under 1 KiB. The cap bounds what a planted file can make
# the broker read on a tool call.
MAX_RECORD_BYTES = 64 * 1024

# A run whose record was not there is re-checked no more often than this, so a
# flood of calls carrying an unbound id cannot become a flood of file opens.
MISS_RECHECK_SECONDS = 1.0

# The agent type becomes part of a filename. The manifest already enforces this shape
# for agent_type; it is checked again here because a bad value would be a path.
_AGENT_FILENAME_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,62}\Z")

# How long a registration is cached before the row is refreshed. This does two
# jobs at once: it keeps the upsert to roughly once per run rather than once per
# tool call, and it advances ``sessions.last_seen_at`` over the life of a long
# run (the liveness signal the registry previously never got — every existing
# row had last_seen_at == started_at, one of them since 2026-07-17).
REFRESH_SECONDS = 60.0

# Bound on the memos. The broker is long-lived and sees an unbounded number of
# runs over weeks, so these cannot be unbounded. Evicting an entry costs one
# redundant upsert or record read, which is idempotent — there is no correctness
# risk in the eviction, only in letting a dict grow forever.
_MEMO_MAX = 512

# (agent_id, run_id) -> monotonic timestamp of the last successful upsert. Keyed by
# agent too, so a memo hit never hands one agent a run another agent registered.
_seen: OrderedDict[tuple[str, str], float] = OrderedDict()
# (run_id, task_id) pairs already linked in this process.
_linked: OrderedDict[tuple[str, str], float] = OrderedDict()
# (agent_type, run_id, task_id) triples a launch record has bound. Positive results only.
_bound: OrderedDict[tuple[str, str, str], float] = OrderedDict()
# (agent_type, run_id, task_id) -> (monotonic time of the last miss, its reason code).
_misses: OrderedDict[tuple[str, str, str], tuple[float, str]] = OrderedDict()
# (agent_type, run_id) pairs already reported unbound: one ops line per run, not per call.
_unbound_logged: OrderedDict[tuple[str, str], float] = OrderedDict()

_records_dir: Path | None = None

# Process-wide binding counters for scoped_mcp_status. A per-run warning cannot tell
# "this run's record is not written yet" from "no run binds at all" (a renamed record
# field, a wrong records directory, a broker that lost read access): these can.
_bound_runs = 0
_last_bound_at: float | None = None
_unbound_runs: dict[str, int] = {}

# This call's attribution verdict: the (run_id, task_id) a sink may record, or
# (None, None). None (unset) until the attribution step has run for the call.
_call_identity: contextvars.ContextVar[tuple[str | None, str | None] | None] = (
    contextvars.ContextVar("scoped_mcp_call_identity", default=None)
)

_UNATTRIBUTED: tuple[None, None] = (None, None)


def configure_session(launch_records_dir: str | None = None) -> None:
    """Set the launch-records directory (manifest ``session.launch_records_dir``)."""
    global _records_dir
    _records_dir = Path(os.path.expanduser(launch_records_dir or DEFAULT_LAUNCH_RECORDS_DIR))


def _launch_records_dir() -> Path:
    if _records_dir is None:
        configure_session(None)
    return _records_dir  # type: ignore[return-value]


def _valid_uuid(value: str | None) -> str | None:
    """Return ``value`` in canonical lower case if it is a UUID, else None.

    Returns None for the literal ``${FORGE_RUN_ID}``, for an empty string, and
    for anything else that is not launcher-minted. See the module docstring for
    why that specific literal is the case that matters. The lower-casing matters
    too: ``sessions.session_id`` is a case-sensitive key, so an upper-cased copy of
    another run's id would otherwise be a different row.
    """
    if not value:
        return None
    value = value.strip()
    return value.lower() if _UUID_RE.match(value) else None


def _header(name: str) -> str | None:
    """Read a header from the in-flight HTTP request, or None outside one.

    ``identity.py`` already reaches into the request context this way; the
    import is local and the failure is swallowed because there is no HTTP
    request under the stdio transport, which is a normal condition rather than
    an error.
    """
    try:
        from fastmcp.server.dependencies import get_http_request

        return get_http_request().headers.get(name)
    except Exception:
        return None


def read_run_identity() -> tuple[str | None, str | None]:
    """Return the shape-validated ``(run_id, task_id)`` the caller *presented*.

    Header first — that is the HTTP transport, which is what is deployed. Falls
    back to the process environment for the stdio transport, where the broker is
    spawned per session and does inherit ``FORGE_RUN_ID`` directly.

    Either element is None when absent or malformed. A malformed value is not an
    error to report to the agent; it simply means this call is not attributable.

    This is a claim, not a verdict: nothing that records or forwards a run id may
    use it directly. Sinks call :func:`call_identity`.
    """
    run_id = _valid_uuid(_header(RUN_ID_HEADER)) or _valid_uuid(os.environ.get("FORGE_RUN_ID"))
    task_id = _valid_uuid(_header(TASK_ID_HEADER)) or _valid_uuid(os.environ.get("FORGE_TASK_ID"))
    return run_id, task_id


def _remember(memo: OrderedDict, key, value) -> None:
    memo[key] = value
    memo.move_to_end(key)
    while len(memo) > _MEMO_MAX:
        memo.popitem(last=False)


def _due(memo: OrderedDict, key, now: float, interval: float) -> bool:
    last = memo.get(key)
    return last is None or (now - last) >= interval


def _read_record(path: str) -> tuple[dict | None, str]:
    """Read one launch record without following a link. Returns (record, reason)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        if e.errno == errno.ENOENT:
            return None, "missing"
        if e.errno in (errno.EACCES, errno.EPERM):
            return None, "eacces"
        if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR, errno.ENXIO):
            return None, "not_regular"
        return None, "read_error"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular"
        # One byte past the cap tells an oversized record from one exactly at it.
        data = os.read(fd, MAX_RECORD_BYTES + 1)
    except OSError:
        return None, "read_error"
    finally:
        os.close(fd)
    if len(data) > MAX_RECORD_BYTES:
        return None, "too_large"
    try:
        record = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        # RecursionError is what json.loads raises on deep nesting; it is not a
        # ValueError, and left uncaught it skipped the miss memo below.
        return None, "bad_json"
    if not isinstance(record, dict):
        return None, "bad_json"
    return record, ""


def _check_record(agent_type: str, run_id: str, task_id: str | None) -> str | None:
    """Return None when the launch record binds the triple, else a short reason code."""
    if task_id is None:
        return "no_task_id"
    if not _AGENT_FILENAME_RE.fullmatch(agent_type):
        return "bad_agent"
    # The name is already safe (a checked agent type and 8 hex digits of a validated
    # UUID). The containment check is a second, independent guard: the joined path
    # must still sit directly in the records directory after normalisation.
    base = os.path.normpath(str(_launch_records_dir()))
    path = os.path.normpath(os.path.join(base, f"{agent_type}-{task_id[:8]}.json"))
    prefix = base if base.endswith(os.sep) else base + os.sep
    if os.path.dirname(path) != base or not path.startswith(prefix):
        return "bad_path"
    try:
        record, reason = _read_record(path)
    except PermissionError:
        return "eacces"
    if record is None:
        return reason
    for field, want in (("agent", agent_type), ("run_id", run_id), ("task_id", task_id)):
        got = record.get(field)
        if not isinstance(got, str):
            return "mismatch"
        if (got if field == "agent" else got.lower()) != want:
            return "mismatch"
    return None


def bind_run_id(agent_type: str, run_id: str, task_id: str | None) -> str | None:
    """Return None if the launch record binds ``run_id`` to ``agent_type``, else why not.

    ``agent_type`` is the broker's agent type, the name task-dispatcher launches
    the agent under and writes into the record — never a header value.

    A positive answer is cached for the life of the process. A miss is not: the
    dispatcher writes the record after ``Popen``, so it is re-read on a later call,
    at most once per ``MISS_RECHECK_SECONDS`` per run. The reason code says which
    unbound outcome it was and never carries file contents.
    """
    if task_id is None:
        return "no_task_id"
    key = (agent_type, run_id, task_id)
    if key in _bound:
        return None
    now = time.monotonic()
    miss = _misses.get(key)
    if miss is not None and (now - miss[0]) < MISS_RECHECK_SECONDS:
        return miss[1]
    try:
        reason = _check_record(agent_type, run_id, task_id)
    except Exception as exc:
        # Anything unforeseen is a miss like any other, so it is memoised and
        # re-read at most once per MISS_RECHECK_SECONDS rather than on every call.
        # Its own reason code keeps a code fault apart from an I/O error, and the
        # exception class (never its message) is logged each time the check runs.
        reason = "check_error"
        # A failing log must not skip the memo below or break fail-open.
        with contextlib.suppress(Exception):
            _log.warning(
                "session_binding_check_failed", agent_type=agent_type, error=type(exc).__name__
            )
    if reason is None:
        global _bound_runs, _last_bound_at
        _misses.pop(key, None)
        _remember(_bound, key, now)
        _bound_runs += 1
        _last_bound_at = time.time()
        return None
    _remember(_misses, key, (now, reason))
    return reason


def _log_unbound(agent_type: str, run_id: str, task_id: str | None, reason: str) -> None:
    if (agent_type, run_id) in _unbound_logged:
        return
    _remember(_unbound_logged, (agent_type, run_id), time.monotonic())
    _unbound_runs[reason] = _unbound_runs.get(reason, 0) + 1
    _log.warning(
        "session_attribution_unbound",
        session_id=run_id,
        agent_type=agent_type,
        task_id=task_id,
        reason=reason,
    )


def binding_health() -> dict:
    """Process-wide binding counters for ``scoped_mcp_status``. Never raises.

    ``bound_runs`` counts runs a launch record has bound since the broker started, and
    ``last_bound_at`` is when the latest one bound (epoch seconds, or None).
    ``unbound_runs`` counts runs that missed at least once, by their first reason code,
    once per run as logged: a run whose first call beats its record counts here and,
    once it binds, in ``bound_runs`` too. Both
    counts are approximate: the memos behind them hold ``_MEMO_MAX`` entries, so a run
    evicted by that many newer runs can count again. A
    broker serving dispatched runs that shows ``unbound_runs`` growing and
    ``bound_runs`` at 0 is not attributing anything: the records directory, its
    permissions or the dispatcher's record format has drifted. Reason codes only,
    never an id or file contents.
    """
    return {
        "bound_runs": _bound_runs,
        "last_bound_at": _last_bound_at,
        "unbound_runs": dict(sorted(_unbound_runs.items())),
    }


def _bound_identity(agent_type: str) -> tuple[str | None, str | None]:
    """The presented ids if the launch record binds them to ``agent_type``, else (None, None)."""
    run_id, task_id = read_run_identity()
    if run_id is None:
        return _UNATTRIBUTED
    reason = bind_run_id(agent_type, run_id, task_id)
    if reason is not None:
        _log_unbound(agent_type, run_id, task_id, reason)
        return _UNATTRIBUTED
    return run_id, task_id


def call_identity(agent_type: str) -> tuple[str | None, str | None]:
    """The ``(run_id, task_id)`` this call's sinks may record, or ``(None, None)``.

    The audit record, the OTel span and the upstream identity headers all read
    this, so they agree with each other and with the registry. Inside the
    middleware chain the attribution step has already decided (binding plus, with
    the registry on, the owner guard). A sink reached without that step binds the
    id itself; it never records an id merely because it was presented.
    """
    try:
        verdict = _call_identity.get()
        if verdict is not None:
            return verdict
        return _bound_identity(agent_type)
    except Exception as e:  # fail-open: an unattributed call, never a failed one
        _log.warning("session_attribution_failed", error=type(e).__name__)
        return _UNATTRIBUTED


async def _attribute(
    agent_id: str, agent_type: str
) -> tuple[tuple[str | None, str | None], str | None]:
    """Decide this call's attribution. Returns (sink verdict, registry session id).

    The launch record binds by agent type; the registry row is owned by agent id.
    """
    run_id, task_id = _bound_identity(agent_type)
    if run_id is None:
        return _UNATTRIBUTED, None

    from .registry_db import get_registry

    registry = await get_registry()
    if not registry.enabled:
        # Bound, and no owner guard to consult: the sinks record it, the FK gets nothing.
        return (run_id, task_id), None

    now = time.monotonic()
    first_sight = (agent_id, run_id) not in _seen
    if _due(_seen, (agent_id, run_id), now, REFRESH_SECONDS):
        # The bool matters. upsert_session is fail-open and swallows its own
        # errors, so without an explicit answer a failed write would still
        # yield a run id here — and the FK would then reject the approval
        # INSERT that carries it. A failed or refused upsert degrades to None,
        # and the sinks drop the id with it.
        if not await registry.upsert_session(
            session_id=run_id,
            agent_id=agent_id,
            transport="headless",
            status="active",
        ):
            return _UNATTRIBUTED, None
        _remember(_seen, (agent_id, run_id), now)
        if first_sight:
            # Once per run, not once per call — the ops log is a queried
            # artifact, and a long run makes hundreds of tool calls.
            _log.info(
                "session_attribution_registered",
                session_id=run_id,
                agent_id=agent_id,
                task_id=task_id,
            )

    # Phase 5 — link the session to the task it was launched for. Gated on the
    # session row existing (above), because session_tasks carries the same FK.
    # build_name is deliberately not passed. It is derivable only by parsing a
    # build-plan path out of the task's context_refs, and the plan is explicit
    # that a path should not be parsed into a schema column — NULL beats a
    # guess. Only memoise on a confirmed write, so a transient failure is
    # retried on the next call rather than recorded as done. Binding requires a
    # task id, so a bound run always has one here.
    if _due(_linked, (run_id, task_id), now, float("inf")) and await registry.insert_session_task(
        session_id=run_id, task_id=task_id, role="target"
    ):
        _remember(_linked, (run_id, task_id), now)

    return (run_id, task_id), run_id


async def attribute_current_call(agent_id: str, agent_type: str) -> str | None:
    """Register the current run as a session and return its id, or None.

    Returns the run id **only after** its ``sessions`` row has been written, so a
    caller can hand the value straight to a foreign key. Returns None when there
    is no bound launcher-minted identity (an interactive session, or an id the
    launch record does not bind to this agent), when the registry is disabled, or
    when the upsert failed or was refused — in every one of those cases the
    correct stored value is NULL.

    Also records this call's verdict for :func:`call_identity`, so the sinks agree
    with what was registered.

    Safe to call on every tool call: the upsert is rate-limited to once per
    ``REFRESH_SECONDS`` per run id.
    """
    try:
        verdict, session_id = await _attribute(agent_id, agent_type)
    except Exception as e:  # fail-open — attribution must never block a tool call
        _log.warning("session_attribution_failed", error=type(e).__name__)
        verdict, session_id = _UNATTRIBUTED, None
    _call_identity.set(verdict)
    return session_id


class SessionAttributionMiddleware:
    """Register the launching run as a session on every tool call.

    Placed **after rate-limit and arg-filter, before HITL** — see
    ``server._build_middleware``, which is what actually governs the position;
    this docstring is not the source of truth for it. Both halves matter. Before
    HITL because the foreign key needs it: HITL mints its approval downstream of
    this, and an approval carrying an id with no session row would be rejected by
    ``hitl_approvals_session_id_fkey``. After the rate limiter because this
    middleware performs a database write, and running it first would put an
    unmetered write ahead of the only thing bounding call volume.

    It also sets the call's attribution verdict, which the sinks downstream of it
    (OTel, ``@audited`` and the mcp_proxy identity headers) read through
    :func:`call_identity`. The verdict is reset when the call returns.

    Registering here rather than only at the HITL gate is deliberate. Most runs
    never trigger a gated call, and a registry that only learns about the runs
    that happened to need an approval could not answer "what has this agent been
    doing" — nor would ``session_tasks`` ever be populated for an ordinary build.

    Cost on the hot path is a dict lookup and a clock read once a run is bound;
    the record is read until it binds (at most once a second per run), and the
    database write is rate-limited to once per ``REFRESH_SECONDS`` per run. An
    interactive session with no launcher-minted id returns before touching the
    filesystem or the registry. Never raises: ``attribute_current_call`` swallows
    everything.
    """

    async def __call__(self, agent_ctx, tool_name, kwargs, call_next):
        token = _call_identity.set(None)
        try:
            await attribute_current_call(agent_ctx.agent_id, agent_ctx.agent_type)
            return await call_next()
        finally:
            _call_identity.reset(token)


def _reset_for_tests() -> None:
    """Clear the process-local memos and the configured directory. Tests only."""
    global _records_dir, _bound_runs, _last_bound_at
    _seen.clear()
    _linked.clear()
    _bound.clear()
    _misses.clear()
    _unbound_logged.clear()
    _unbound_runs.clear()
    _bound_runs = 0
    _last_bound_at = None
    _records_dir = None


__all__ = [
    "DEFAULT_LAUNCH_RECORDS_DIR",
    "RUN_ID_HEADER",
    "TASK_ID_HEADER",
    "SessionAttributionMiddleware",
    "attribute_current_call",
    "bind_run_id",
    "call_identity",
    "configure_session",
    "read_run_identity",
]

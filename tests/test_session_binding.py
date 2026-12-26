"""Run-id binding to the dispatcher's launch record, and the one verdict every sink reads.

A run id counts only when task-dispatcher's record ``<agent>-<task8>.json`` names this
broker's agent, that run id and that task id.
"""

from __future__ import annotations

import asyncio
import errno
import json
import os
import re
import socket
import threading
import time
from typing import Any
from unittest.mock import AsyncMock

import pytest
import structlog

from scoped_mcp import session
from scoped_mcp.audit import audited
from scoped_mcp.identity import AgentContext

RUN = "11111111-2222-4333-8444-555555555555"
TASK = "deadbeef-0000-4111-8222-333333333333"
OTHER_RUN = "99999999-8888-4777-8666-555555555555"
# Letters in both halves, so a case flip changes the run id as well as the task id.
CASE_RUN = "abcdef11-2222-4333-8444-5555555555ab"


@pytest.fixture(autouse=True)
def records(monkeypatch, tmp_path):
    session._reset_for_tests()
    monkeypatch.delenv("FORGE_RUN_ID", raising=False)
    monkeypatch.delenv("FORGE_TASK_ID", raising=False)
    records_dir = tmp_path / "task-launches"
    records_dir.mkdir()
    session.configure_session(str(records_dir))
    yield records_dir
    session._reset_for_tests()


def write_record(records_dir, agent, run_id=RUN, task_id=TASK, **extra) -> Any:
    path = records_dir / f"{agent}-{task_id[:8]}.json"
    path.write_text(json.dumps({"run_id": run_id, "task_id": task_id, "agent": agent, **extra}))
    return path


def present(monkeypatch, run_id=RUN, task_id=TASK) -> None:
    values = {session.RUN_ID_HEADER: run_id, session.TASK_ID_HEADER: task_id}
    monkeypatch.setattr(session, "_header", lambda name: values.get(name))


class _Registry:
    def __init__(self, enabled=True, upsert_ok=True):
        self.enabled = enabled
        self._upsert_ok = upsert_ok
        self.upserts: list[dict] = []

    async def upsert_session(self, **kw):
        self.upserts.append(kw)
        return self._upsert_ok

    async def insert_session_task(self, **kw):
        return True


def use_registry(monkeypatch, registry):
    async def _get_registry():
        return registry

    monkeypatch.setattr("scoped_mcp.registry_db.get_registry", _get_registry)
    return registry


# -- the binding -------------------------------------------------------------


def test_a_matching_record_binds(records):
    write_record(records, "developer")
    assert session.bind_run_id("developer", RUN, TASK) is None


def test_no_task_id_is_unbound_without_reading(records, monkeypatch):
    write_record(records, "developer")
    opened = []
    monkeypatch.setattr(session.os, "open", lambda *a, **k: opened.append(a) or 1 / 0)
    assert session.bind_run_id("developer", RUN, None) == "no_task_id"
    assert opened == []


def test_no_record_is_missing(records):
    assert session.bind_run_id("developer", RUN, TASK) == "missing"


def test_a_record_naming_another_agent_is_a_mismatch(records):
    path = records / f"developer-{TASK[:8]}.json"
    path.write_text(json.dumps({"agent": "sysadmin", "run_id": RUN, "task_id": TASK}))
    assert session.bind_run_id("developer", RUN, TASK) == "mismatch"


def test_another_agents_launch_does_not_bind_this_agent(records):
    write_record(records, "sysadmin")
    assert session.bind_run_id("developer", RUN, TASK) == "missing"


def test_a_different_run_id_is_a_mismatch(records):
    write_record(records, "developer", run_id=OTHER_RUN)
    assert session.bind_run_id("developer", RUN, TASK) == "mismatch"


def test_a_different_task_id_under_the_same_prefix_is_a_mismatch(records):
    same_prefix = TASK[:8] + "-ffff-4fff-8fff-ffffffffffff"
    write_record(records, "developer", task_id=same_prefix)
    assert session.bind_run_id("developer", RUN, TASK) == "mismatch"


def test_a_symlink_is_not_followed(records, tmp_path):
    target = write_record(tmp_path, "developer")
    (records / target.name).symlink_to(target)
    assert session.bind_run_id("developer", RUN, TASK) == "not_regular"


def test_a_directory_is_not_regular(records):
    (records / f"developer-{TASK[:8]}.json").mkdir()
    assert session.bind_run_id("developer", RUN, TASK) == "not_regular"


def test_a_fifo_does_not_block_the_call(records):
    fifo = records / f"developer-{TASK[:8]}.json"
    os.mkfifo(fifo)
    result: list = []
    worker = threading.Thread(
        target=lambda: result.append(session.bind_run_id("developer", RUN, TASK)), daemon=True
    )
    worker.start()
    worker.join(timeout=2)
    if worker.is_alive():
        # Release the blocked reader so the test fails instead of hanging.
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(timeout=2)
        pytest.fail("opening the record blocked on a FIFO")
    assert result == ["not_regular"]


def test_an_oversized_record_is_refused(records):
    write_record(records, "developer", pad="x" * session.MAX_RECORD_BYTES)
    assert session.bind_run_id("developer", RUN, TASK) == "too_large"


def test_the_read_is_bounded_to_one_byte_past_the_cap(records, monkeypatch):
    write_record(records, "developer")
    reads: list[int] = []
    real_read = os.read

    def counting_read(fd, n):
        reads.append(n)
        return real_read(fd, n)

    monkeypatch.setattr(session.os, "read", counting_read)
    assert session.bind_run_id("developer", RUN, TASK) is None
    assert reads == [session.MAX_RECORD_BYTES + 1]


def test_a_record_exactly_at_the_cap_is_read(records):
    record = {"agent": "developer", "run_id": RUN, "task_id": TASK}
    body = json.dumps(record)
    padded = body[:-1] + " " * (session.MAX_RECORD_BYTES - len(body)) + "}"
    (records / f"developer-{TASK[:8]}.json").write_text(padded)
    assert len(padded) == session.MAX_RECORD_BYTES
    assert session.bind_run_id("developer", RUN, TASK) is None


@pytest.mark.parametrize("content", [b"{not json", b"[1, 2]", b"\xff\xfe\x00", b"null"])
def test_malformed_records_are_refused(records, content):
    (records / f"developer-{TASK[:8]}.json").write_bytes(content)
    assert session.bind_run_id("developer", RUN, TASK) == "bad_json"


@pytest.mark.parametrize(
    "record",
    [
        {"run_id": RUN, "task_id": TASK},
        {"agent": "developer", "task_id": TASK},
        {"agent": "developer", "run_id": RUN},
        {"agent": "developer", "run_id": 7, "task_id": TASK},
        {"agent": ["developer"], "run_id": RUN, "task_id": TASK},
        {"agent": "Developer", "run_id": RUN, "task_id": TASK},
    ],
)
def test_missing_or_wrongly_typed_fields_are_a_mismatch(records, record):
    (records / f"developer-{TASK[:8]}.json").write_text(json.dumps(record))
    assert session.bind_run_id("developer", RUN, TASK) == "mismatch"


def test_an_unreadable_directory_is_eacces_not_missing(records, monkeypatch):
    """Giving brokers their own OS users is planned. If they then lose read
    access to the records, the reason must say so rather than look like a missing file."""

    def denied(*args, **kwargs):
        raise OSError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(session.os, "open", denied)
    assert session.bind_run_id("developer", RUN, TASK) == "eacces"


async def test_a_permission_error_still_lets_the_call_through(records, monkeypatch):
    write_record(records, "developer")
    present(monkeypatch)
    use_registry(monkeypatch, _Registry())

    def denied(*args, **kwargs):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(session.os, "open", denied)
    mw = session.SessionAttributionMiddleware()
    ctx = AgentContext(agent_id="developer-01", agent_type="developer")
    assert await mw(ctx, "t", {}, AsyncMock(return_value="ran")) == "ran"


def test_a_record_written_after_the_first_call_binds_later(records, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(session.time, "monotonic", lambda: clock[0])
    assert session.bind_run_id("developer", RUN, TASK) == "missing"
    write_record(records, "developer")
    clock[0] += session.MISS_RECHECK_SECONDS
    assert session.bind_run_id("developer", RUN, TASK) is None


def test_a_miss_flood_reads_the_file_once_per_interval(records, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(session.time, "monotonic", lambda: clock[0])
    opens = []
    real_open = os.open
    monkeypatch.setattr(session.os, "open", lambda *a, **k: opens.append(a) or real_open(*a, **k))
    for _ in range(100):
        assert session.bind_run_id("developer", RUN, TASK) == "missing"
    assert len(opens) == 1


def test_an_upper_cased_header_binds_and_is_carried_lower_case(records, monkeypatch):
    """Closes bf8f44b6551f4007: a case flip is the same run, never a second row."""
    write_record(records, "developer", run_id=CASE_RUN)
    present(monkeypatch, CASE_RUN.upper(), TASK.upper())
    assert CASE_RUN.upper() != CASE_RUN
    assert session.read_run_identity() == (CASE_RUN, TASK)
    assert session.call_identity("developer") == (CASE_RUN, TASK)


def test_an_upper_cased_record_binds(records):
    path = records / f"developer-{TASK[:8]}.json"
    path.write_text(
        json.dumps({"agent": "developer", "run_id": CASE_RUN.upper(), "task_id": TASK.upper()})
    )
    assert session.bind_run_id("developer", CASE_RUN, TASK) is None


async def test_case_variants_of_one_run_write_one_lower_case_sessions_row(records, monkeypatch):
    """bf8f44b6551f4007: the registry sees the canonical id only, so an upper-case copy is
    the same row, never a second one with its own owner."""
    write_record(records, "developer", run_id=CASE_RUN)
    reg = use_registry(monkeypatch, _Registry())
    for run, task in (
        (CASE_RUN.upper(), TASK.upper()),
        (CASE_RUN, TASK),
        (CASE_RUN.title(), TASK),
    ):
        present(monkeypatch, run, task)
        assert await session.attribute_current_call("developer-01", "developer") == CASE_RUN
    assert {u["session_id"] for u in reg.upserts} == {CASE_RUN}


async def test_a_memo_hit_is_per_agent(records, monkeypatch):
    """Closes e222c57566da31f7: a run cached for one agent is not handed to another."""
    write_record(records, "developer")
    present(monkeypatch)
    reg = use_registry(monkeypatch, _Registry())
    assert await session.attribute_current_call("developer-01", "developer") == RUN
    assert await session.attribute_current_call("sysadmin-01", "sysadmin") is None
    assert [u["agent_id"] for u in reg.upserts] == ["developer-01"]


async def test_presenting_another_agents_fresh_run_id_gains_nothing(records, monkeypatch):
    """The dispatcher launched developer with RUN/TASK and wrote its record.
    sysadmin reads the id and calls first. sysadmin's call is unbound and writes no row;
    developer's first call afterwards binds and owns the run."""
    write_record(records, "developer")
    present(monkeypatch)
    reg = use_registry(monkeypatch, _Registry())

    assert await session.attribute_current_call("sysadmin-01", "sysadmin") is None
    assert reg.upserts == []

    assert await session.attribute_current_call("developer-01", "developer") == RUN
    assert [(u["session_id"], u["agent_id"]) for u in reg.upserts] == [(RUN, "developer-01")]


async def test_unbound_is_logged_once_per_run_with_a_reason_code_only(records, monkeypatch):
    path = records / f"developer-{TASK[:8]}.json"
    path.write_text('{"agent": "developer", "run_id": "SECRET-CONTENT", "task_id": "x"}')
    present(monkeypatch)
    use_registry(monkeypatch, _Registry())
    clock = [1000.0]
    monkeypatch.setattr(session.time, "monotonic", lambda: clock[0])
    with structlog.testing.capture_logs() as logs:
        for _ in range(5):
            await session.attribute_current_call("developer-01", "developer")
            clock[0] += session.MISS_RECHECK_SECONDS
    unbound = [e for e in logs if e["event"] == "session_attribution_unbound"]
    assert len(unbound) == 1
    assert unbound[0]["reason"] == "mismatch"
    assert "SECRET-CONTENT" not in repr(logs)


@pytest.mark.parametrize("agent", ["../x", "a/b", "", "Developer", ".hidden"])
def test_a_path_like_agent_id_never_touches_the_filesystem(records, monkeypatch, agent):
    monkeypatch.setattr(session.os, "open", lambda *a, **k: 1 / 0)
    assert session.bind_run_id(agent, RUN, TASK) == "bad_agent"


async def test_the_record_binds_the_agent_type_and_the_row_keeps_the_agent_id(records, monkeypatch):
    """task-dispatcher names the record and its `agent` field by agent type
    (`developer`); forge's brokers run as AGENT_ID `developer-01`. The binding keys on
    the type, and the registry row stays owned by the agent id."""
    write_record(records, "developer")
    present(monkeypatch)
    reg = use_registry(monkeypatch, _Registry())
    assert session.bind_run_id("developer-01", RUN, TASK) == "missing"
    assert session.bind_run_id("developer", RUN, TASK) is None
    assert await session.attribute_current_call("developer-01", "developer") == RUN
    assert [(u["session_id"], u["agent_id"]) for u in reg.upserts] == [(RUN, "developer-01")]


def test_an_underscore_agent_type_is_a_valid_filename(records):
    """The manifest allows `_` in agent_type, so the filename check must too."""
    write_record(records, "doc_health")
    assert session.bind_run_id("doc_health", RUN, TASK) is None


@pytest.mark.parametrize("agent", ["../escape", "sub/dir", "../task-launches"])
def test_a_name_that_leaves_the_directory_is_refused_even_past_the_agent_check(
    records, monkeypatch, agent
):
    """The containment check is independent of the agent-type pattern: with that
    pattern defeated, a traversing name still never reaches the filesystem.
    ``../task-launches`` lands in a sibling (``<dir>-deadbeef.json``) whose path still
    starts with the directory's own name, which a bare prefix check would let through."""
    monkeypatch.setattr(session, "_AGENT_FILENAME_RE", re.compile(r".*"))
    monkeypatch.setattr(session.os, "open", lambda *a, **k: 1 / 0)
    assert session.bind_run_id(agent, RUN, TASK) == "bad_path"


def test_the_default_directory_is_forges(monkeypatch, tmp_path):
    session._reset_for_tests()
    monkeypatch.setenv("HOME", str(tmp_path))
    assert session._launch_records_dir() == tmp_path / ".claude/comms/artifacts/task-launches"


def test_the_manifest_setting_is_optional_and_must_be_absolute():
    from scoped_mcp.manifest import Manifest

    base = {"agent_type": "a", "modules": {"x": {}}}
    assert Manifest.model_validate(base).session.launch_records_dir is None
    m = Manifest.model_validate({**base, "session": {"launch_records_dir": "~/runs"}})
    assert m.session.launch_records_dir == "~/runs"
    with pytest.raises(ValueError):
        Manifest.model_validate({**base, "session": {"launch_records_dir": "relative/dir"}})
    with pytest.raises(ValueError):
        Manifest.model_validate({**base, "session": {"records": "/x"}})
    with pytest.raises(ValueError):
        Manifest.model_validate({**base, "session": {"launch_records_dir": "/runs\x00/x"}})
    with pytest.raises(ValueError):
        Manifest.model_validate({**base, "session": {"launch_records_dir": ""}})


def test_the_agent_type_length_bound(records):
    """63 characters is the longest agent type that may name a record; 64 is refused."""
    ok = "a" * 63
    write_record(records, ok)
    assert session.bind_run_id(ok, RUN, TASK) is None
    assert session.bind_run_id("a" * 64, RUN, TASK) == "bad_agent"


def test_a_deeply_nested_record_is_bad_json_and_its_miss_is_memoised(records, monkeypatch):
    """json.loads raises RecursionError, not ValueError, on deep nesting. It must still
    be a bad_json miss, re-read at most once per interval like any other."""
    (records / f"developer-{TASK[:8]}.json").write_text("[" * 60000)
    opens = []
    real_open = session.os.open
    monkeypatch.setattr(session.os, "open", lambda *a, **k: opens.append(a) or real_open(*a, **k))
    assert session.bind_run_id("developer", RUN, TASK) == "bad_json"
    assert session.bind_run_id("developer", RUN, TASK) == "bad_json"
    assert len(opens) == 1
    assert ("developer", RUN, TASK) in session._misses


def test_an_unforeseen_error_in_the_check_is_a_memoised_miss(records, monkeypatch):
    """Whatever escapes the record check is a check_error miss, not an exception that
    skips the memo and re-reads on every call. Its own code keeps a fault in the check
    apart from an I/O error, and the log names the exception class, never its message."""
    calls = []

    def _boom(*a):
        calls.append(a)
        raise RuntimeError("unexpected secret-ish text")

    monkeypatch.setattr(session, "_check_record", _boom)
    with structlog.testing.capture_logs() as logs:
        assert session.bind_run_id("developer", RUN, TASK) == "check_error"
        assert session.bind_run_id("developer", RUN, TASK) == "check_error"
    assert len(calls) == 1
    failed = [e for e in logs if e["event"] == "session_binding_check_failed"]
    assert len(failed) == 1
    assert failed[0]["error"] == "RuntimeError"
    assert "unexpected" not in repr(failed[0])


def test_the_filesystem_root_as_the_directory_is_not_bad_path(monkeypatch):
    """With launch_records_dir "/", the prefix must be "/", not "//"."""
    session.configure_session("/")
    monkeypatch.setattr(session, "_read_record", lambda path: (None, "missing"))
    assert session._check_record("developer", RUN, TASK) == "missing"


def test_a_record_as_task_dispatcher_writes_it_binds(records):
    """The contract with task-dispatcher's write_run_record: the file is
    ``<agent_type>-<task_id[:8]>.json`` and holds at least ``agent``, ``run_id`` and
    ``task_id`` among its other fields. A record of that shape, extra fields included,
    must bind; dropping or renaming any of the three must not."""
    record = {
        "run_id": RUN,
        "task_id": TASK,
        "agent": "developer",
        "launched_by": "dispatcher",
        "run_as_user": None,
        "launcher": "claude",
        "workflow_mode": "semi-auto",
        "build_name": None,
        "started": "2026-12-25T14:06:05Z",
        "pid": 4242,
        "pid_start_ticks": 123456,
        "child_pid": 4243,
        "child_pid_start_ticks": 123457,
        "ended": None,
        "exit_code": None,
        "log_path": "/tmp/run.log",
    }
    path = records / f"developer-{TASK[:8]}.json"
    path.write_text(json.dumps(record))
    assert session.bind_run_id("developer", RUN, TASK) is None
    for field in ("agent", "run_id", "task_id"):
        session._reset_for_tests()
        session.configure_session(str(records))
        renamed = {(f"{k}_" if k == field else k): v for k, v in record.items()}
        path.write_text(json.dumps(renamed))
        assert session.bind_run_id("developer", RUN, TASK) == "mismatch", field


def test_a_failing_log_in_the_check_error_path_still_memoises_the_miss(records, monkeypatch):
    """The check_error log line is best effort: if logging itself raises, the miss is
    still memoised and bind_run_id still answers instead of raising."""
    calls = []

    def _boom(*a):
        calls.append(a)
        raise RuntimeError("unexpected")

    class _BrokenLog:
        def warning(self, *a, **k):
            raise ValueError("log sink down")

    monkeypatch.setattr(session, "_check_record", _boom)
    monkeypatch.setattr(session, "_log", _BrokenLog())
    assert session.bind_run_id("developer", RUN, TASK) == "check_error"
    assert session.bind_run_id("developer", RUN, TASK) == "check_error"
    assert len(calls) == 1


def test_binding_health_counts_bound_and_unbound_runs(records, monkeypatch):
    monkeypatch.setattr(session.time, "time", lambda: 1_767_000_000.0)
    monkeypatch.setattr(session.time, "monotonic", lambda: 5.0)
    assert session.binding_health() == {"bound_runs": 0, "last_bound_at": None, "unbound_runs": {}}
    write_record(records, "developer")
    present(monkeypatch)
    assert session.call_identity("developer") == (RUN, TASK)
    assert session.call_identity("developer") == (RUN, TASK)
    present(monkeypatch, run_id=OTHER_RUN)
    assert session.call_identity("developer") == (None, None)
    assert session.call_identity("developer") == (None, None)
    present(monkeypatch, task_id="00000000-0000-4000-8000-000000000000")
    session._misses.clear()
    session._unbound_logged.clear()
    assert session.call_identity("developer") == (None, None)
    health = session.binding_health()
    assert health["bound_runs"] == 1
    # Epoch seconds from time.time(), not the monotonic clock bind_run_id also reads.
    assert health["last_bound_at"] == 1_767_000_000.0
    assert health["unbound_runs"] == {"mismatch": 1, "missing": 1}


# -- one verdict for every sink ----------------------------------------------


def _sinks(monkeypatch, registry) -> tuple[dict, dict, dict]:
    """One call through attribution -> OTel -> @audited -> mcp_proxy identity headers.

    That is server._build_middleware's order: SessionAttributionMiddleware runs before
    OtelMiddleware, and both wrap the @audited tool, inside which mcp_proxy builds its
    upstream headers. Returns (audit record, span attributes, upstream headers).
    """
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from scoped_mcp.contrib.otel import OtelMiddleware
    from scoped_mcp.modules.mcp_proxy import McpProxyModule

    use_registry(monkeypatch, registry)
    ctx = AgentContext(agent_id="developer-01", agent_type="developer")
    sent: dict = {}

    class _Mod:
        agent_ctx = ctx

        async def tool(self):
            # The real method, unbound: constructing the module would discover tools
            # over the network, and only agent_ctx is read here.
            sent.update(McpProxyModule._identity_headers(self))
            return "ok"

    fn = audited("developer_tool")(_Mod().tool)
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    otel = OtelMiddleware(tracer_provider=provider)
    attribution = session.SessionAttributionMiddleware()

    async def call():
        return await attribution(ctx, "developer_tool", {}, lambda: otel(ctx, "t", {}, fn))

    with structlog.testing.capture_logs() as logs:
        assert asyncio.run(call()) == "ok"
    (record,) = [e for e in logs if e["event"] == "tool_call"]
    (span,) = exporter.get_finished_spans()
    return record, dict(span.attributes), sent


def _carried(record, span, headers) -> tuple:
    return (
        (record["run_id"], record["task_id"]),
        (span.get("forge.run_id"), span.get("forge.task_id")),
        (headers.get("X-Forge-Run-Id"), headers.get("X-Forge-Task-Id")),
    )


def test_bound_with_the_registry_off_reaches_every_sink(records, monkeypatch):
    write_record(records, "developer")
    present(monkeypatch)
    assert _carried(*_sinks(monkeypatch, _Registry(enabled=False))) == ((RUN, TASK),) * 3


def test_unbound_reaches_no_sink(records, monkeypatch):
    present(monkeypatch)
    assert _carried(*_sinks(monkeypatch, _Registry(enabled=False))) == ((None, None),) * 3


def test_another_agents_record_reaches_no_sink(records, monkeypatch):
    write_record(records, "sysadmin")
    present(monkeypatch)
    assert _carried(*_sinks(monkeypatch, _Registry())) == ((None, None),) * 3


def test_an_owner_guard_refusal_reaches_no_sink(records, monkeypatch):
    """Closes 547fa2cb1b4005b1: the registry refused the id, so the audit log, the span
    and the upstream must not record it either."""
    write_record(records, "developer")
    present(monkeypatch)
    assert _carried(*_sinks(monkeypatch, _Registry(upsert_ok=False))) == ((None, None),) * 3


def test_bound_and_accepted_reaches_every_sink(records, monkeypatch):
    write_record(records, "developer")
    present(monkeypatch)
    assert _carried(*_sinks(monkeypatch, _Registry())) == ((RUN, TASK),) * 3


def test_a_sink_outside_the_chain_binds_for_itself(records, monkeypatch):
    present(monkeypatch)
    assert session.call_identity("developer") == (None, None)
    write_record(records, "developer")
    session._misses.clear()
    assert session.call_identity("developer") == (RUN, TASK)


async def test_the_verdict_does_not_outlive_its_call(records, monkeypatch):
    """A later sink in the same task must not inherit an earlier call's verdict."""
    path = write_record(records, "developer")
    present(monkeypatch)
    use_registry(monkeypatch, _Registry(enabled=False))
    ctx = AgentContext(agent_id="developer-01", agent_type="developer")
    await session.SessionAttributionMiddleware()(ctx, "t", {}, AsyncMock())
    path.unlink()
    session._bound.clear()
    assert session._call_identity.get() is None
    assert session.call_identity("developer") == (None, None)


# -- the deployed header path ------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def identity_server():
    """A real streamable-HTTP FastMCP server whose tool returns read_run_identity()."""
    import uvicorn
    from fastmcp import FastMCP

    app = FastMCP("identity")

    @app.tool
    def who() -> dict:
        run_id, task_id = session.read_run_identity()
        return {"run_id": run_id, "task_id": task_id}

    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(app.http_app(), host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/mcp"
    server.should_exit = True
    thread.join(timeout=5)


def _call_who(url: str, headers: dict[str, str]) -> dict:
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport

    async def go():
        async with Client(StreamableHttpTransport(url, headers=headers)) as client:
            result = await client.call_tool("who", {})
            return result.structured_content

    return asyncio.run(go())


def test_the_ids_are_read_from_real_request_headers(identity_server):
    """Kills 590e6219613e5215 / 0cdce60460910311: a misspelt header constant, or a _header
    that returns None, would make the deployed transport attribute nothing."""
    got = _call_who(identity_server, {"X-Forge-Run-Id": RUN, "X-Forge-Task-Id": TASK})
    assert got == {"run_id": RUN, "task_id": TASK}


def test_no_headers_reads_nothing_control(identity_server):
    assert _call_who(identity_server, {}) == {"run_id": None, "task_id": None}

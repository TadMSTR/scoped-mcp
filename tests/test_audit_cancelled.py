"""A cancelled tool call still leaves an audit record and a bus event (D4).

``asyncio.CancelledError`` is a ``BaseException``, so ``@audited``'s ``except Exception``
never saw it: an agent could send ``notifications/cancelled`` (or drop the connection)
after a write had been forwarded, and nothing recorded that the call happened.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
import structlog

from scoped_mcp.audit import audited, configure_audit
from scoped_mcp.identity import AgentContext


class _Module:
    def __init__(self) -> None:
        self.agent_ctx = AgentContext(agent_id="test-agent", agent_type="test")


async def _start_and_cancel(tmp_path: Path | None = None) -> tuple[list[dict], BaseException]:
    started = asyncio.Event()

    async def _write(self: _Module, path: str) -> str:
        started.set()
        await asyncio.sleep(3600)  # the upstream has the request; the reply never comes
        return "done"

    wrapped = audited("proxy_delete_file")(_write)
    with structlog.testing.capture_logs() as logs:
        task = asyncio.create_task(wrapped(_Module(), path="/srv/x"))
        await started.wait()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError as exc:
            raised = exc
        else:  # pragma: no cover
            raise AssertionError("the cancelled call returned")
        await asyncio.sleep(0)
    return logs, raised


async def test_cancelled_call_writes_a_tool_cancelled_record() -> None:
    logs, raised = await _start_and_cancel()
    assert isinstance(raised, asyncio.CancelledError)
    cancelled = [r for r in logs if r["event"] == "tool_cancelled"]
    assert len(cancelled) == 1
    record = cancelled[0]
    assert record["tool"] == "proxy_delete_file"
    assert record["agent_id"] == "test-agent"
    assert record["status"] == "cancelled"
    assert record["args"] == {"path": "/srv/x"}
    assert isinstance(record["elapsed_ms"], float)
    assert not any(r["event"] in {"tool_call", "tool_error"} for r in logs)


async def test_cancelled_call_respects_log_args_false() -> None:
    configure_audit(log_args=False)
    try:
        logs, _ = await _start_and_cancel()
    finally:
        configure_audit()
    cancelled = [r for r in logs if r["event"] == "tool_cancelled"]
    assert cancelled and "args" not in cancelled[0]


async def test_cancelled_call_emits_a_bus_event(tmp_path: Path) -> None:
    configure_audit(agent_bus_emit=True, agent_bus_comms_dir=str(tmp_path))
    try:
        await _start_and_cancel()
        events: list[dict[str, Any]] = []
        for _ in range(200):
            files = list((tmp_path / "logs").glob("*-session.jsonl"))
            if files:
                events = [json.loads(line) for line in files[0].read_text().splitlines()]
                if events:
                    break
            await asyncio.sleep(0.01)
    finally:
        configure_audit()
    assert len(events) == 1
    assert events[0]["event"] == "tool.called"
    assert events[0]["metadata"]["tool"] == "proxy_delete_file"
    assert events[0]["metadata"]["outcome"] == "cancelled"


async def test_completed_and_failed_calls_are_unchanged() -> None:
    async def _ok(self: _Module) -> str:
        return "fine"

    async def _bad(self: _Module) -> str:
        raise ValueError("nope")

    with structlog.testing.capture_logs() as logs:
        assert await audited("m_ok")(_ok)(_Module()) == "fine"
        with pytest.raises(ValueError):
            await audited("m_bad")(_bad)(_Module())
    events = [r["event"] for r in logs]
    assert "tool_call" in events and "tool_error" in events
    assert "tool_cancelled" not in events


async def test_cancelled_call_emits_nothing_when_bus_emit_is_off(tmp_path: Path) -> None:
    """The comms dir alone is not consent to emit: agent_bus_emit gates it."""
    configure_audit(agent_bus_emit=False, agent_bus_comms_dir=str(tmp_path))
    try:
        logs, _ = await _start_and_cancel()
        for _ in range(20):
            await asyncio.sleep(0.01)
    finally:
        configure_audit()
    assert any(r["event"] == "tool_cancelled" for r in logs)
    assert not (tmp_path / "logs").exists() or not list((tmp_path / "logs").iterdir())

"""Exported spans never carry raw error text (D6, #1677).

Two leaks, both invisible to the MagicMock-span tests in test_otel.py:

- ``OtelMiddleware`` opened its span with ``start_as_current_span`` defaults, so the SDK's
  ``use_span`` recorded the raw exception (message and traceback) and overwrote the
  redacted status with ``f"{type}: {exc}"``.
- fastmcp's client span puts an upstream ``isError`` text in the span status, and its
  ``client_span`` records any client exception raw.

These tests use the real SDK with an in-memory exporter, so they see what an OTLP
collector would receive.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest

pytest.importorskip("opentelemetry.sdk")

from fastmcp import Client as FastMCPClient
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from opentelemetry import trace
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.util._once import Once

from scoped_mcp.audit import audited, configure_audit, configure_value_redaction
from scoped_mcp.contrib.otel import OtelMiddleware, RedactingSpanExporter, install_tracer_provider
from scoped_mcp.contrib.response_filter import ResponseFilter
from scoped_mcp.identity import AgentContext
from scoped_mcp.modules.mcp_proxy import McpProxyModule

KNOWN_SECRET = "known-secret-" + "value-0123"
GH_TOKEN = "ghp_" + "A" * 36
FILTERED = "sk-" + "w" * 24

_REDACT = {"name": "response-credential-leak", "pattern": "sk-[a-zA-Z0-9]{20,}", "action": "redact"}


@pytest.fixture
def exporter(monkeypatch: pytest.MonkeyPatch) -> Iterator[InMemorySpanExporter]:
    """A fresh global SDK provider for each test, installed the way production does it."""
    monkeypatch.setattr(trace, "_TRACER_PROVIDER_SET_ONCE", Once())
    monkeypatch.setattr(trace, "_TRACER_PROVIDER", None)
    memory = InMemorySpanExporter()
    assert install_tracer_provider(memory, batch=False) is True
    configure_value_redaction(environ={"UPSTREAM_TOKEN": KNOWN_SECRET})
    configure_audit(response_filter=ResponseFilter([_REDACT], agent_id="test-agent"))
    yield memory
    configure_audit(response_filter=None)


def _all_text(spans: tuple[ReadableSpan, ...] | list[ReadableSpan]) -> str:
    parts: list[str] = []
    for span in spans:
        parts.append(str(span.status.description))
        parts.extend(f"{k}={v}" for k, v in (span.attributes or {}).items())
        for event in span.events:
            parts.append(event.name)
            parts.extend(f"{k}={v}" for k, v in (event.attributes or {}).items())
    return "\n".join(parts)


def _assert_clean(text: str) -> None:
    for leaked in (KNOWN_SECRET, GH_TOKEN, FILTERED):
        assert leaked not in text


async def test_module_error_span_is_redacted(exporter: InMemorySpanExporter) -> None:
    ctx = AgentContext(agent_id="test-agent", agent_type="test")
    err = RuntimeError(f"auth failed token={KNOWN_SECRET} gh={GH_TOKEN} key={FILTERED}")
    with pytest.raises(RuntimeError):
        await OtelMiddleware()(ctx, "mod_tool", {}, AsyncMock(side_effect=err))
    spans = exporter.get_finished_spans()
    assert spans
    text = _all_text(spans)
    _assert_clean(text)
    assert "auth failed" in text  # the diagnosis survives
    # One exception event, ours: the SDK's raw record_exception is off.
    (span,) = spans
    assert [e.name for e in span.events] == ["exception"]


async def test_middleware_span_status_is_not_overwritten_by_the_sdk(
    exporter: InMemorySpanExporter,
) -> None:
    ctx = AgentContext(agent_id="test-agent", agent_type="test")
    err = ValueError(f"bad {KNOWN_SECRET}")
    with pytest.raises(ValueError):
        await OtelMiddleware()(ctx, "mod_tool", {}, AsyncMock(side_effect=err))
    (span,) = exporter.get_finished_spans()
    assert span.status.description is not None
    assert KNOWN_SECRET not in span.status.description


async def test_middleware_status_text_is_bounded(exporter: InMemorySpanExporter) -> None:
    ctx = AgentContext(agent_id="test-agent", agent_type="test")
    with pytest.raises(ValueError):
        await OtelMiddleware()(ctx, "mod_tool", {}, AsyncMock(side_effect=ValueError("x" * 5000)))
    (span,) = exporter.get_finished_spans()
    assert len(span.status.description or "") <= 600
    assert len(span.events[0].attributes["exception.message"]) <= 600


async def test_upstream_is_error_text_is_redacted_in_the_client_span(
    exporter: InMemorySpanExporter,
) -> None:
    up = FastMCP("upstream")

    @up.tool
    def fails() -> str:
        raise ToolError(f"401 Unauthorized key={FILTERED} token={KNOWN_SECRET}")

    with patch("scoped_mcp.modules.mcp_proxy.Client", lambda *_a, **_k: FastMCPClient(up)):
        # A worker thread, as in production: discovery runs asyncio.run().
        mod = await asyncio.to_thread(
            McpProxyModule,
            AgentContext(agent_id="test-agent", agent_type="test"),
            credentials={},
            config={"url": "http://u.test/mcp"},
        )
        method = next(m for m in mod.get_tool_methods(mode=None) if m.__name__ == "fails")
        app = FastMCP("broker")
        app.tool(audited("up_fails")(method), name="fails")
        async with FastMCPClient(app) as client:
            result = await client.call_tool("fails", {}, raise_on_error=False)
    assert result.is_error
    spans = exporter.get_finished_spans()
    client_spans = [s for s in spans if s.kind == trace.SpanKind.CLIENT]
    assert client_spans, [s.name for s in spans]
    _assert_clean(_all_text(spans))


async def test_client_exception_event_is_redacted(exporter: InMemorySpanExporter) -> None:
    tracer = trace.get_tracer("third-party")

    def _connect() -> None:
        raise RuntimeError(f"Client failed to connect: https://u:{KNOWN_SECRET}@h/ {GH_TOKEN}")

    with pytest.raises(RuntimeError), tracer.start_as_current_span("raw"):
        _connect()
    (span,) = exporter.get_finished_spans()
    text = _all_text([span])
    _assert_clean(text)
    stack = span.events[0].attributes["exception.stacktrace"]
    assert "RuntimeError" in stack  # still useful for debugging


def test_redacting_exporter_passes_ok_spans_through() -> None:
    inner = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(RedactingSpanExporter(inner)))
    with provider.get_tracer("t").start_as_current_span("ok") as span:
        span.set_attribute("k", "v")
    (out,) = inner.get_finished_spans()
    assert out.name == "ok"
    assert out.attributes == {"k": "v"}
    assert out.status.status_code == trace.StatusCode.UNSET


def test_install_on_a_foreign_sdk_provider_reports_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trace, "_TRACER_PROVIDER_SET_ONCE", Once())
    monkeypatch.setattr(trace, "_TRACER_PROVIDER", None)
    trace.set_tracer_provider(TracerProvider())
    import structlog

    with structlog.testing.capture_logs() as logs:
        assert install_tracer_provider(InMemorySpanExporter()) is False
    assert any(r["event"] == "otel_span_redaction_unavailable" for r in logs)

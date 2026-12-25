"""OpenTelemetry middleware for scoped-mcp tool call tracing.

Emits one span per tool invocation. Span attributes:
    scoped_mcp.agent.id       — agent identifier
    scoped_mcp.agent.type     — agent type
    scoped_mcp.tool.name      — full namespaced tool name
    scoped_mcp.call.status    — "ok" | "error"
    forge.run_id, forge.task_id — the dispatcher run and task, when present (1.20.0)
    scoped_mcp.result.<name>  — mcp_proxy result_attributes counts, a JSON string (1.20.0)

Tool arguments (kwargs) are intentionally excluded from span attributes to
prevent credential or sensitive data leakage to the OTLP collector endpoint.

Install the [otel] extra to use this:
    pip install scoped-mcp[otel]

The OtelMiddleware is auto-enabled when OTEL_EXPORTER_OTLP_ENDPOINT is set.
Configure the OTLP exporter via standard OTel SDK environment variables:
    OTEL_EXPORTER_OTLP_ENDPOINT=http://signoz-host:4317
    OTEL_EXPORTER_OTLP_ENDPOINT=https://otlp.langfuse.com  # Langfuse OTLP

For Langfuse, also set:
    OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic <base64-encoded key>

Note: when OTEL_EXPORTER_OTLP_ENDPOINT points to a cloud endpoint (e.g.
otlp.langfuse.com), span data including agent_id, agent_type, and tool names
is sent to that service. This is operational metadata, not PII. Tool arguments
are never included in spans.

Tool arguments are forwarded to the upstream server without validation —
upstream servers are responsible for their own input validation.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

import structlog
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

from ..audit import _MAX_ARG_LEN, log_screening_failure, screen_reported_text
from ..session import call_identity

_TRACER_NAME = "scoped_mcp"
_log = structlog.get_logger("ops")

# Exception-event attributes whose values are free text from an exception.
_EXCEPTION_TEXT_KEYS = ("exception.message", "exception.stacktrace")


def _span_text(text: str, source: str, *, limit: int | None = _MAX_ARG_LEN) -> str:
    """Error text as it may be exported: filtered, redacted and, by default, bounded."""
    screened = screen_reported_text(text, source, "otel", patterns=True)
    if limit is not None and len(screened) > limit:
        return screened[:limit] + "...[truncated]"
    return screened


def _bounded_attributes(attributes: Any, dropped: int) -> Any:
    from opentelemetry.attributes import BoundedAttributes

    bounded = BoundedAttributes(attributes=attributes, extended_attributes=True)
    bounded.dropped = dropped
    return bounded


def _bounded_list(items: Any, dropped: int) -> Any:
    from opentelemetry.sdk.util import BoundedList

    bounded = BoundedList.from_seq(None, items)
    bounded.dropped = dropped
    return bounded


class RedactingSpanExporter:
    """Wraps a SpanExporter; every span leaves with its error text screened (#1677).

    Some spans scoped-mcp does not create carry raw error text. fastmcp's client span
    puts an upstream ``isError`` text in its status and records any client exception
    whole, and the SDK's ``use_span`` does the same for any span opened with the
    defaults. This screens, on every exported span, the status description and the
    ``exception.message`` / ``exception.stacktrace`` of each event, with the response
    filter and the log sinks' redaction. Attributes and everything else pass unchanged.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def export(self, spans: Any) -> Any:
        return self._inner.export([self._screen(span) for span in spans])

    def shutdown(self) -> None:
        self._inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._inner.force_flush(timeout_millis)

    @staticmethod
    def _screen(span: Any) -> Any:
        from opentelemetry.sdk.trace import Event, ReadableSpan

        try:
            status = span.status
            if status.description:
                status = Status(status.status_code, _span_text(status.description, span.name))
            events = []
            for event in span.events:
                attrs = event.attributes or {}
                if any(k in attrs for k in _EXCEPTION_TEXT_KEYS):
                    attrs = dict(attrs)
                    if "exception.message" in attrs:
                        attrs["exception.message"] = _span_text(
                            str(attrs["exception.message"]), span.name
                        )
                    if "exception.stacktrace" in attrs:
                        attrs["exception.stacktrace"] = _span_text(
                            str(attrs["exception.stacktrace"]), span.name, limit=None
                        )
                    attrs = _bounded_attributes(attrs, event.dropped_attributes)
                    event = Event(event.name, attrs, event.timestamp)
                events.append(event)
            # The SDK reports a dropped count only from its own bounded containers; the
            # plain sequences the accessors return would export every count as 0.
            return ReadableSpan(
                name=span.name,
                context=span.context,
                parent=span.parent,
                resource=span.resource,
                attributes=_bounded_attributes(span.attributes, span.dropped_attributes),
                events=_bounded_list(events, span.dropped_events),
                links=_bounded_list(span.links, span.dropped_links),
                kind=span.kind,
                status=status,
                start_time=span.start_time,
                end_time=span.end_time,
                instrumentation_scope=span.instrumentation_scope,
            )
        except Exception as exc:
            # Never export what could not be screened: the span survives, its text does not.
            from opentelemetry.sdk.trace import ReadableSpan

            log_screening_failure("otel_span_screen_failed", type(exc).__name__)

            return ReadableSpan(
                name=span.name,
                context=span.context,
                parent=span.parent,
                resource=span.resource,
                kind=span.kind,
                status=Status(span.status.status_code),
                start_time=span.start_time,
                end_time=span.end_time,
                instrumentation_scope=span.instrumentation_scope,
            )


def install_tracer_provider(exporter: Any = None, *, batch: bool = True) -> bool:
    """Install the process tracer provider, exporting through ``RedactingSpanExporter``.

    ``exporter`` defaults to the OTLP exporter the standard ``OTEL_EXPORTER_OTLP_*``
    environment selects. Returns False, and changes nothing, when an SDK provider is
    already installed: its exporters are not ours to wrap, so spans other code creates
    would leave unscreened. That is logged as ``otel_span_redaction_unavailable``.
    """
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor

    if "sdk" in type(trace.get_tracer_provider()).__module__:
        _log.warning(
            "otel_span_redaction_unavailable",
            reason="an SDK tracer provider was already installed; its export is not screened",
        )
        return False
    if exporter is None:
        if os.environ.get("OTEL_EXPORTER_OTLP_PROTOCOL", "").startswith("http"):
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        else:
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        exporter = OTLPSpanExporter()
    processor = BatchSpanProcessor if batch else SimpleSpanProcessor
    provider = TracerProvider(resource=Resource.create())
    provider.add_span_processor(processor(RedactingSpanExporter(exporter)))
    trace.set_tracer_provider(provider)
    return True


def _credential_gauge_values(health: dict) -> tuple[float, float]:
    """Map a credential_health() snapshot to (healthy_gauge, failures_gauge).

    Pure so the observable-gauge translation is unit-testable without an OTel SDK:
      * scoped_mcp.credentials.healthy  → 1.0 healthy / 0.0 degraded
      * scoped_mcp.vault.consecutive_renewal_failures → current failure streak
    """
    healthy = 1.0 if health.get("token_healthy", True) else 0.0
    failures = float(health.get("consecutive_failures", 0) or 0)
    return healthy, failures


def init_credential_metrics(
    credential_health_fn: Callable[[], dict],
    agent_id: str,
    agent_type: str,
    meter_provider: Any = None,
) -> bool:
    """Register OTel observable gauges for Vault credential health (L4 / SMCP-26).

    Two pull-based gauges observe ``credential_health_fn()`` on the SDK's collection
    schedule, so no per-event plumbing is needed and a SigNoz alert rule can fire on
    ``scoped_mcp.credentials.healthy == 0`` or a rising failure count. This is the
    durable, queryable second alert path that complements the Matrix ops-alert.

    Opt-in and degradeable exactly like the tracing path: returns False (no-op) if the
    OpenTelemetry metrics SDK or an OTLP metric exporter is unavailable, and never
    raises. Reuses an already-installed SDK MeterProvider; otherwise installs one wired
    to the standard ``OTEL_EXPORTER_OTLP_*`` environment. ``meter_provider`` may be passed
    to use an explicit provider instead of the process-global one (used by tests and any
    caller that manages its own provider).
    """
    try:
        from opentelemetry import metrics
        from opentelemetry.metrics import Observation
    except ImportError:
        return False

    provider = meter_provider
    if provider is None:
        try:
            provider = metrics.get_meter_provider()
            if "sdk" not in type(provider).__module__:
                from opentelemetry.sdk.metrics import MeterProvider
                from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
                from opentelemetry.sdk.resources import Resource

                if os.environ.get("OTEL_EXPORTER_OTLP_PROTOCOL", "").startswith("http"):
                    from opentelemetry.exporter.otlp.proto.http.metric_exporter import (
                        OTLPMetricExporter,
                    )
                else:
                    from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import (
                        OTLPMetricExporter,
                    )

                reader = PeriodicExportingMetricReader(OTLPMetricExporter())
                provider = MeterProvider(resource=Resource.create(), metric_readers=[reader])
                metrics.set_meter_provider(provider)
        except ImportError:
            return False

    meter = provider.get_meter(_TRACER_NAME)
    attributes = {"scoped_mcp.agent.id": agent_id, "scoped_mcp.agent.type": agent_type}

    def _safe_health() -> dict:
        try:
            return credential_health_fn()
        except Exception:
            # Never let a gauge callback raise into the SDK collector.
            return {"token_healthy": False, "consecutive_failures": 0}

    def _observe_healthy(_options: Any) -> list:
        healthy, _ = _credential_gauge_values(_safe_health())
        return [Observation(healthy, attributes)]

    def _observe_failures(_options: Any) -> list:
        _, failures = _credential_gauge_values(_safe_health())
        return [Observation(failures, attributes)]

    meter.create_observable_gauge(
        "scoped_mcp.credentials.healthy",
        callbacks=[_observe_healthy],
        description="1 when the Vault token is healthy, 0 when degraded",
    )
    meter.create_observable_gauge(
        "scoped_mcp.vault.consecutive_renewal_failures",
        callbacks=[_observe_failures],
        description="Consecutive Vault token renewal failures (0 when healthy)",
    )
    _log.info("credential_metrics_registered", agent_id=agent_id)
    return True


class OtelMiddleware:
    """Emits an OTel span for every tool call passing through scoped-mcp."""

    def __init__(self, tracer_provider: Any = None) -> None:
        self._tracer = trace.get_tracer(
            _TRACER_NAME,
            tracer_provider=tracer_provider,
        )

    async def __call__(
        self,
        agent_ctx: Any,
        tool_name: str,
        kwargs: dict[str, Any],
        call_next: Callable,
    ) -> Any:
        # The SDK defaults would record the raw exception (message and traceback) and
        # replace the redacted status below with f"{type}: {exc}" on the way out.
        with self._tracer.start_as_current_span(
            tool_name, record_exception=False, set_status_on_exception=False
        ) as span:
            span.set_attribute("scoped_mcp.agent.id", agent_ctx.agent_id)
            span.set_attribute("scoped_mcp.agent.type", agent_ctx.agent_type)
            span.set_attribute("scoped_mcp.tool.name", tool_name)
            # Dispatcher run and task, when the call's attribution verdict carries them:
            # a trace can then be found by task id without going through an upstream.
            # An id the binding refused is left off. Attribution only.
            run_id, task_id = call_identity(agent_ctx.agent_type)
            if run_id:
                span.set_attribute("forge.run_id", run_id)
            if task_id:
                span.set_attribute("forge.task_id", task_id)
            try:
                result = await call_next()
                span.set_status(Status(StatusCode.OK))
                span.set_attribute("scoped_mcp.call.status", "ok")
                return result
            except Exception as exc:
                try:
                    text = _span_text(str(exc), tool_name)
                except Exception:
                    text = type(exc).__name__
                span.add_event(
                    "exception",
                    attributes={
                        "exception.type": type(exc).__name__,
                        "exception.message": text,
                        "exception.stacktrace": "",
                    },
                )
                span.set_status(Status(StatusCode.ERROR, text))
                span.set_attribute("scoped_mcp.call.status", "error")
                raise

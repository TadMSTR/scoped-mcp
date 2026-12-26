"""Tests for server.py helpers — the middleware builder, manifest-validate CLI, and
main() dispatch. The async serve loop (_run_serve) needs a live transport harness and is
intentionally left out of scope (see the coverage plan)."""

from __future__ import annotations

import argparse
import textwrap
from pathlib import Path

import pytest

from scoped_mcp.contrib.arg_filter import ArgumentFilterMiddleware
from scoped_mcp.contrib.rate_limit import RateLimitMiddleware
from scoped_mcp.hitl import HitlMiddleware
from scoped_mcp.manifest import ArgumentFilterRule, HitlConfig, RateLimitsConfig
from scoped_mcp.server import _build_middleware, _run_validate, main
from scoped_mcp.session import SessionAttributionMiddleware
from scoped_mcp.state import build_state_backend


def _state():
    return build_state_backend("in_process")


# ── _build_middleware ─────────────────────────────────────────────────────────


def test_build_middleware_only_attribution_when_no_config(monkeypatch) -> None:
    """With no manifest config the stack is session attribution alone.

    Attribution is unconditional (vikunja#596): it is a no-op without
    AGENT_REGISTRY_DSN and a no-op for any session the launcher did not mint a
    run id for, so gating it on config would only add a way to forget it.
    """
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    mw = _build_middleware("agent-x", "research", _state(), None, None, None)
    assert [type(m) for m in mw] == [SessionAttributionMiddleware]


def test_build_middleware_assembles_full_stack(monkeypatch) -> None:
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    mw = _build_middleware(
        "agent-x",
        "research",
        _state(),
        RateLimitsConfig(global_limit="5/minute"),
        [ArgumentFilterRule(name="no-secrets", pattern="secret")],
        HitlConfig(approval_required=["dangerous_*"]),
    )
    # Order matters: rate-limit → arg-filter → attribution → HITL (documented in
    # server.py). Attribution sits BEFORE HITL because hitl_approvals carries a
    # real foreign key to sessions, and AFTER the rate limiter because it does a
    # database write that must not run unmetered.
    assert [type(m) for m in mw] == [
        RateLimitMiddleware,
        ArgumentFilterMiddleware,
        SessionAttributionMiddleware,
        HitlMiddleware,
    ]


def test_build_middleware_skips_hitl_when_empty(monkeypatch) -> None:
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    # approval_required and shadow both empty → no HITL middleware.
    mw = _build_middleware("agent-x", "research", _state(), None, None, HitlConfig())
    assert [type(m) for m in mw] == [SessionAttributionMiddleware]
    assert not any(isinstance(m, HitlMiddleware) for m in mw)


def test_build_middleware_appends_otel_when_endpoint_set(monkeypatch) -> None:
    """OTEL_EXPORTER_OTLP_ENDPOINT auto-enables the OtelMiddleware (offline-patched)."""
    pytest.importorskip("opentelemetry.sdk.trace")
    from opentelemetry import trace
    from opentelemetry.sdk.trace import export as sdk_trace_export

    from scoped_mcp.contrib.otel import OtelMiddleware

    grpc_trace = pytest.importorskip("opentelemetry.exporter.otlp.proto.grpc.trace_exporter")

    from unittest.mock import MagicMock

    # Neuter the span export path so building the provider starts no network exporter.
    # The processor is only stored on the provider, never exercised (no spans emitted).
    monkeypatch.setattr(trace, "set_tracer_provider", lambda p: None)
    monkeypatch.setattr(sdk_trace_export, "BatchSpanProcessor", lambda *a, **k: MagicMock())
    monkeypatch.setattr(grpc_trace, "OTLPSpanExporter", lambda *a, **k: object())
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_PROTOCOL", raising=False)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.test:4317")

    mw = _build_middleware("agent-x", "research", _state(), None, None, None)
    # Otel is appended last, after the always-present attribution middleware.
    assert [type(m) for m in mw] == [SessionAttributionMiddleware, OtelMiddleware]


def test_build_middleware_logs_when_requested_tracing_cannot_load(monkeypatch) -> None:
    """The endpoint asks for tracing and the OTel import fails: startup goes on without
    it, and one ops warning says so, with the exception type and not its text."""
    import structlog

    from scoped_mcp.contrib import otel

    def _missing() -> None:
        raise ModuleNotFoundError("No module named 'exporter-sentinel-77'")

    monkeypatch.setattr(otel, "install_tracer_provider", _missing)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.test:4317")
    with structlog.testing.capture_logs() as logs:
        mw = _build_middleware("agent-x", "research", _state(), None, None, None)
    assert [type(m) for m in mw] == [SessionAttributionMiddleware]
    hits = [r for r in logs if r.get("event") == "otel_unavailable"]
    assert len(hits) == 1, logs
    assert hits[0]["log_level"] == "warning"
    assert hits[0]["error_type"] == "ModuleNotFoundError"
    assert "exporter-sentinel-77" not in repr(hits[0])


def test_build_middleware_logs_nothing_when_tracing_is_not_requested(monkeypatch) -> None:
    import structlog

    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    with structlog.testing.capture_logs() as logs:
        _build_middleware("agent-x", "research", _state(), None, None, None)
    assert not [r for r in logs if r.get("event") == "otel_unavailable"]


# ── _run_validate + main() dispatch ───────────────────────────────────────────

_VALID_MANIFEST = """\
    agent_type: research
    description: A research agent
    modules:
      filesystem:
        mode: read
        config:
          base_path: /tmp/agents
"""


def _write(tmp_path: Path, content: str) -> str:
    f = tmp_path / "manifest.yml"
    f.write_text(textwrap.dedent(content))
    return str(f)


def test_run_validate_ok(tmp_path: Path, capsys) -> None:
    _run_validate(argparse.Namespace(manifest=_write(tmp_path, _VALID_MANIFEST)))
    assert "OK: manifest valid" in capsys.readouterr().err


def test_run_validate_invalid_exits_1(tmp_path: Path, capsys) -> None:
    path = _write(tmp_path, "agent_type: research\nmodules: not-a-mapping\n")
    with pytest.raises(SystemExit) as exc:
        _run_validate(argparse.Namespace(manifest=path))
    assert exc.value.code == 1
    assert "INVALID:" in capsys.readouterr().err


def test_main_validate_dispatch(tmp_path: Path, capsys) -> None:
    main(["validate", "--manifest", _write(tmp_path, _VALID_MANIFEST)])
    assert "OK: manifest valid" in capsys.readouterr().err


def test_main_without_manifest_exits() -> None:
    # No subcommand and no legacy --manifest → prints help and exits non-zero.
    with pytest.raises(SystemExit):
        main([])


def test_attribution_runs_after_rate_limit_and_before_hitl(monkeypatch) -> None:
    """Both halves of the placement are load-bearing, so pin both.

    Before HITL: hitl_approvals.session_id is a real foreign key, so the sessions
    row must exist before the gate mints an approval referencing it.
    After the rate limiter: this middleware performs a database write, and an
    unmetered write ahead of the limiter would let an agent looping calls with a
    fresh run id grow the sessions table without ever hitting the limit.
    """
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    mw = _build_middleware(
        "agent-x",
        "research",
        _state(),
        RateLimitsConfig(global_limit="5/minute"),
        [ArgumentFilterRule(name="no-secrets", pattern="secret")],
        HitlConfig(approval_required=["dangerous_*"]),
    )
    types = [type(m) for m in mw]
    assert types.index(SessionAttributionMiddleware) > types.index(RateLimitMiddleware)
    assert types.index(SessionAttributionMiddleware) > types.index(ArgumentFilterMiddleware)
    assert types.index(SessionAttributionMiddleware) < types.index(HitlMiddleware)


# ── HTTP pre-flight refusals (vikunja#1219) ───────────────────────────────────


@pytest.mark.parametrize(
    "environ", [{}, {"SCOPED_MCP_BEARER_TOKEN": ""}, {"SCOPED_MCP_BEARER_TOKEN": "  \n"}]
)
def test_http_auth_refuses_without_bearer_token(environ: dict) -> None:
    from scoped_mcp.exceptions import ConfigError
    from scoped_mcp.identity import AgentContext
    from scoped_mcp.server import _build_http_auth

    with pytest.raises(ConfigError, match="refusing to bind an unauthenticated HTTP port"):
        _build_http_auth(AgentContext(agent_id="dev", agent_type="developer"), environ)


async def test_http_auth_claim_equals_the_env_identity() -> None:
    """Pins today's single-issuer equality: the token's agent_id claim is the identity
    modules scope by. resolve_request_identity prefers the claim for the audit record, so a
    divergence would make the audit log name a different agent than the one scoped."""
    from scoped_mcp.identity import AgentContext
    from scoped_mcp.server import _build_http_auth

    ctx = AgentContext(agent_id="dev-07", agent_type="developer")
    verifier = _build_http_auth(ctx, {"SCOPED_MCP_BEARER_TOKEN": "placeholder-token"})
    assert await verifier.verify_token("wrong-token-xx") is None
    access = await verifier.verify_token("placeholder-token")
    assert access is not None
    assert access.claims["agent_id"] == ctx.agent_id
    assert access.client_id == ctx.agent_id


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.10", "::", "example.com", ""])
def test_http_bind_refuses_non_loopback_host(host: str) -> None:
    from scoped_mcp.exceptions import ConfigError
    from scoped_mcp.server import _check_http_bind

    with pytest.raises(ConfigError, match="refuses non-loopback host"):
        _check_http_bind(host, 8080)


def test_http_bind_requires_a_port() -> None:
    from scoped_mcp.exceptions import ConfigError
    from scoped_mcp.server import _check_http_bind

    with pytest.raises(ConfigError, match="requires --port"):
        _check_http_bind("127.0.0.1", 0)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_http_bind_accepts_loopback(host: str) -> None:
    from scoped_mcp.server import _check_http_bind

    _check_http_bind(host, 8080)


def test_run_serve_refuses_http_without_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """The extracted check is the one _run_serve calls: no token → exit 1, nothing served."""
    from unittest.mock import patch

    manifest = _write(tmp_path, _VALID_MANIFEST)
    monkeypatch.setenv("AGENT_ID", "dev")
    monkeypatch.setenv("AGENT_TYPE", "research")
    monkeypatch.delenv("SCOPED_MCP_BEARER_TOKEN", raising=False)
    args = argparse.Namespace(
        manifest=manifest, transport="http", host="127.0.0.1", port=8080, path="/mcp"
    )
    with (
        patch("scoped_mcp.server.configure_logging"),
        patch("scoped_mcp.server.build_server") as build,
        pytest.raises(SystemExit) as exc,
    ):
        from scoped_mcp.server import _run_serve

        _run_serve(args)
    assert exc.value.code == 1
    build.assert_not_called()
    assert "SCOPED_MCP_BEARER_TOKEN" in capsys.readouterr().err


def test_run_serve_refuses_non_loopback_bind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from unittest.mock import patch

    manifest = _write(tmp_path, _VALID_MANIFEST)
    monkeypatch.setenv("AGENT_ID", "dev")
    monkeypatch.setenv("AGENT_TYPE", "research")
    monkeypatch.setenv("SCOPED_MCP_BEARER_TOKEN", "placeholder-token")
    args = argparse.Namespace(
        manifest=manifest, transport="http", host="0.0.0.0", port=8080, path="/mcp"
    )
    with (
        patch("scoped_mcp.server.configure_logging"),
        patch("scoped_mcp.server.build_server") as build,
        patch("scoped_mcp.server.signal.signal"),
        pytest.raises(SystemExit) as exc,
    ):
        from scoped_mcp.server import _run_serve

        _run_serve(args)
    assert exc.value.code == 1
    build.return_value.run.assert_not_called()
    assert "non-loopback" in capsys.readouterr().err


# ── _run_serve hands the built middleware stack to build_server ──
# A mutation run showed `middleware=middleware` -> `middleware=[]` survived the suite:
# nothing checked that the stack _build_middleware returns (HITL included) reaches the
# server. Dropping it would let gated tools run unapproved with every test green.

_HITL_MANIFEST = """\
    agent_type: research
    modules:
      filesystem:
        mode: read
        config:
          base_path: {base}
    state_backend:
      type: dragonfly
      url: redis://127.0.0.1:1
    hitl:
      approval_required:
        - filesystem.read_file
"""


def test_run_serve_passes_built_middleware_to_build_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from unittest.mock import patch

    from scoped_mcp import server as server_mod
    from scoped_mcp.hitl import HitlMiddleware
    from scoped_mcp.state import InProcessBackend

    manifest = _write(tmp_path, _HITL_MANIFEST.format(base=tmp_path / "agents"))
    monkeypatch.setenv("AGENT_ID", "dev")
    monkeypatch.setenv("AGENT_TYPE", "research")
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    built: list[list] = []
    real_build_middleware = server_mod._build_middleware

    def _capture(**kwargs):
        stack = real_build_middleware(**kwargs)
        built.append(stack)
        return stack

    with (
        patch("scoped_mcp.server.configure_logging"),
        patch("scoped_mcp.server.build_state_backend", return_value=InProcessBackend()),
        patch("scoped_mcp.server._build_middleware", side_effect=_capture),
        patch("scoped_mcp.server.build_server") as build,
        patch("scoped_mcp.server.signal.signal"),
    ):
        server_mod._run_serve(argparse.Namespace(manifest=manifest, transport="stdio"))

    assert len(built) == 1
    stack = built[0]
    assert any(isinstance(m, HitlMiddleware) for m in stack)
    build.assert_called_once()
    assert build.call_args.kwargs["middleware"] is stack
    build.return_value.run.assert_called_once_with(transport="stdio")


# ── the startup failure print is redacted ─────────────────


def test_startup_failure_stderr_is_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """A Vault login failure names the configured address and the client's error text."""
    from unittest.mock import patch

    from scoped_mcp.exceptions import CredentialError

    token = "hvs.CAESIJ" + "k" * 40
    manifest = _write(tmp_path, _VALID_MANIFEST)
    monkeypatch.setenv("AGENT_ID", "dev")
    monkeypatch.setenv("AGENT_TYPE", "research")
    args = argparse.Namespace(manifest=manifest, transport="stdio")
    password = "s3cr3t" + "-pw"
    failure = CredentialError(
        f"Vault authentication failed at 'https://vaultuser:{password}@vault:8200': "
        f"permission denied for token {token}"
    )
    with (
        patch("scoped_mcp.server.configure_logging"),
        patch("scoped_mcp.server.build_server", side_effect=failure),
        pytest.raises(SystemExit) as exc,
    ):
        from scoped_mcp.server import _run_serve

        _run_serve(args)
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "Vault authentication failed" in err, "the failure was not printed at all"
    assert password not in err
    assert "vaultuser" not in err
    assert token not in err


# ── _run_serve hands the HTTP bearer verifier to build_server ──
# A mutation run showed `auth=auth` -> `auth=None` survived the suite: the no-token test
# exits before build_server runs, and the bind test never read the kwarg. A broker then
# serves /mcp with no bearer check.


def _serve_http(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build_side_effect=None):
    from unittest.mock import MagicMock, patch

    from scoped_mcp import server as server_mod

    manifest = _write(tmp_path, _VALID_MANIFEST)
    monkeypatch.setenv("AGENT_ID", "dev")
    monkeypatch.setenv("AGENT_TYPE", "research")
    monkeypatch.setenv("SCOPED_MCP_BEARER_TOKEN", "wired-bearer-token")
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    built_auth: list = []
    real_build_auth = server_mod._build_http_auth

    def _capture_auth(*a, **k):
        verifier = real_build_auth(*a, **k)
        built_auth.append(verifier)
        return verifier

    with (
        patch("scoped_mcp.server.configure_logging"),
        patch("scoped_mcp.server._build_http_auth", side_effect=_capture_auth),
        patch("scoped_mcp.server.build_server", side_effect=build_side_effect) as build,
        patch("scoped_mcp.server.signal.signal"),
    ):
        if build_side_effect is None:
            build.return_value = MagicMock()
        server_mod._run_serve(
            argparse.Namespace(
                manifest=manifest, transport="http", host="127.0.0.1", port=8471, path="/mcp"
            )
        )
    return build, built_auth


def test_run_serve_passes_the_built_bearer_verifier_to_build_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from scoped_mcp.http_auth import BearerTokenVerifier

    build, built_auth = _serve_http(tmp_path, monkeypatch)
    assert len(built_auth) == 1
    assert isinstance(built_auth[0], BearerTokenVerifier)
    build.assert_called_once()
    # Identity, not just non-None: the verifier _build_http_auth returned is the one served.
    assert build.call_args.kwargs["auth"] is built_auth[0]
    assert build.call_args.kwargs["transport"] == "http"
    build.return_value.run.assert_called_once_with(
        transport="streamable-http", host="127.0.0.1", port=8471, path="/mcp"
    )


def test_run_serve_http_app_refuses_mcp_without_bearer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end: the server _run_serve builds refuses /mcp with no or a wrong bearer."""
    from unittest.mock import MagicMock

    from starlette.testclient import TestClient

    from scoped_mcp.registry import build_server as real_build_server

    servers: list = []

    def _real_build(*a, **k):
        servers.append(real_build_server(*a, **k))
        # Hand _run_serve a stand-in so .run() binds nothing.
        return MagicMock()

    _serve_http(tmp_path, monkeypatch, build_side_effect=_real_build)
    assert len(servers) == 1
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    with TestClient(servers[0].http_app(path="/mcp")) as client:
        assert client.post("/mcp", json=body).status_code == 401
        wrong = {"Authorization": "Bearer not-the-token"}
        assert client.post("/mcp", json=body, headers=wrong).status_code == 401
        good = {"Authorization": "Bearer wired-bearer-token"}
        assert client.post("/mcp", json=body, headers=good).status_code != 401


# ── the shadow-only half of the HITL registration condition ──
# `or hitl_cfg.shadow` was never run: every test set approval_required, or nothing.
# Dropping it builds no HitlMiddleware for a shadow-only manifest, so shadowed tools run.


@pytest.mark.asyncio
async def test_build_middleware_registers_hitl_for_shadow_only_config(monkeypatch) -> None:
    from scoped_mcp.identity import AgentContext
    from scoped_mcp.middleware import MiddlewareChain

    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    mw = _build_middleware("agent-x", "research", _state(), None, None, HitlConfig(shadow=["x_*"]))
    assert [type(m) for m in mw] == [SessionAttributionMiddleware, HitlMiddleware]

    ran: list[str] = []

    async def x_delete(path: str) -> str:
        ran.append(path)
        return "EXECUTED"

    ctx = AgentContext(agent_id="agent-x", agent_type="research")
    wrapped = MiddlewareChain(mw).wrap("x_delete", x_delete, agent_ctx=ctx)
    result = await wrapped(path="/srv/data")
    assert ran == [], "a shadowed tool reached its handler"
    assert result["shadow"] is True


# ── the OTel branch installs the redacting tracer provider ──
# Deleting the install_tracer_provider() call survived: the existing test checks only the
# middleware types. Client spans would then export without RedactingSpanExporter.


def _neuter_otel_export(monkeypatch) -> list:
    """Record every provider set, and stop the exporter reaching a network."""
    pytest.importorskip("opentelemetry.sdk.trace")
    from opentelemetry import trace

    grpc_trace = pytest.importorskip("opentelemetry.exporter.otlp.proto.grpc.trace_exporter")
    installed: list = []
    monkeypatch.setattr(trace, "set_tracer_provider", installed.append)
    monkeypatch.setattr(grpc_trace, "OTLPSpanExporter", lambda *a, **k: object())
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_PROTOCOL", raising=False)
    return installed


def test_build_middleware_installs_redacting_tracer_provider(monkeypatch) -> None:
    # First, so a missing otel extra skips the test rather than erroring on the import.
    installed = _neuter_otel_export(monkeypatch)
    from opentelemetry.sdk.trace import TracerProvider

    from scoped_mcp.contrib.otel import RedactingSpanExporter

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.test:4317")

    _build_middleware("agent-x", "research", _state(), None, None, None)

    assert len(installed) == 1, "the OTel branch did not install a tracer provider"
    provider = installed[0]
    assert isinstance(provider, TracerProvider)
    processors = provider._active_span_processor._span_processors
    exporters = [p.span_exporter for p in processors]
    try:
        assert any(isinstance(e, RedactingSpanExporter) for e in exporters), exporters
    finally:
        provider.shutdown()


def test_build_middleware_installs_no_tracer_provider_without_endpoint(monkeypatch) -> None:
    installed = _neuter_otel_export(monkeypatch)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    _build_middleware("agent-x", "research", _state(), None, None, None)
    assert installed == []


# ── manifest rate-limit and argument-filter config reaches the middleware ──
# The stack tests compared types only, so `per_tool=None` or `rules=[]` survived.


def test_build_middleware_passes_rate_limit_and_filter_config(monkeypatch) -> None:
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    rule = ArgumentFilterRule(name="no-secrets", pattern="secret")
    mw = _build_middleware(
        "agent-x",
        "research",
        _state(),
        RateLimitsConfig(global_limit="5/minute", per_tool={"filesystem_write_file": "20/minute"}),
        [rule],
        None,
    )
    rate, filt = mw[0], mw[1]
    assert isinstance(rate, RateLimitMiddleware)
    assert rate._global_spec == "5/minute"
    assert rate._per_tool == {"filesystem_write_file": (20, 60, "20/minute")}
    assert isinstance(filt, ArgumentFilterMiddleware)
    assert [r.name for r in filt._rules] == ["no-secrets"]


# ── _run_serve puts the manifest's ${VAR} values in the redaction set ──
# Same class as the bearer-verifier gap above: `configure_value_redaction()` without the
# manifest's names
# survived, so a value behind a name that does not look secret logged verbatim.


def test_run_serve_redacts_values_behind_manifest_var_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import secrets
    from unittest.mock import patch

    from scoped_mcp import server as server_mod
    from scoped_mcp.audit import _redact_string

    secret = f"hv-{secrets.token_hex(10)}"  # made at run time: no literal to exempt
    monkeypatch.setenv("UPSTREAM_HEADER_VALUE", secret)
    monkeypatch.setenv("AGENT_ID", "dev")
    monkeypatch.setenv("AGENT_TYPE", "research")
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    manifest = _write(
        tmp_path,
        _VALID_MANIFEST + "    audit:\n      agent_bus_comms_dir: ${UPSTREAM_HEADER_VALUE}\n",
    )
    with (
        patch("scoped_mcp.server.configure_logging"),
        patch("scoped_mcp.server.build_server"),
        patch("scoped_mcp.server.signal.signal") as register,
    ):
        server_mod._run_serve(argparse.Namespace(manifest=manifest, transport="stdio"))
    assert secret not in _redact_string(f"header {secret} sent")
    # The patch above is not only there to keep the handler off the test process:
    # without the registration, PM2's stop is a SIGKILL that skips module shutdown hooks.
    import signal

    register.assert_called_once()
    signum, handler = register.call_args.args
    assert signum == signal.SIGTERM
    with pytest.raises(SystemExit) as exited:
        handler(signal.SIGTERM, None)
    assert exited.value.code == 0


# ── the manifest's shared state reaches the rate limiter ─────────────────────
# Mutation `state=state` -> `state=build_state_backend("in_process")` survived: the stack
# test checks only the middleware types. A per-process backend makes every limit
# per-process, so N brokers on one Dragonfly would each allow the full quota.


def test_build_middleware_gives_the_rate_limiter_the_shared_state(monkeypatch) -> None:
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    state = _state()
    mw = _build_middleware(
        "agent-x", "research", state, RateLimitsConfig(global_limit="5/minute"), None, None
    )
    (rate,) = [m for m in mw if isinstance(m, RateLimitMiddleware)]
    assert rate._state is state


# ── _run_serve hands the manifest's audit settings to configure_audit ─────────
# Mutations `response_filter=_response_filter` -> `None` and `log_args` forced to True
# survived: no test ran _run_serve with response_filters or audit.log_args set. Checked by
# effect on a real audited call: the response is filtered and the record has no args.

_AUDIT_MANIFEST = """\
    agent_type: research
    modules:
      filesystem:
        mode: read
        config:
          base_path: {base}
    response_filters:
      - name: strip-marker
        pattern: "w2-response-marker"
        action: redact
    audit:
      log_args: false
    session:
      launch_records_dir: {records}
"""


async def test_run_serve_applies_the_manifests_audit_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from unittest.mock import patch

    import structlog

    from scoped_mcp import server as server_mod
    from scoped_mcp import session
    from scoped_mcp.audit import audited, configure_audit
    from scoped_mcp.identity import AgentContext
    from scoped_mcp.state import InProcessBackend

    records = tmp_path / "launch-records"
    manifest = _write(tmp_path, _AUDIT_MANIFEST.format(base=tmp_path / "agents", records=records))
    monkeypatch.setenv("AGENT_ID", "dev")
    monkeypatch.setenv("AGENT_TYPE", "research")
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)

    class _Module:
        agent_ctx = AgentContext(agent_id="dev", agent_type="research")

    async def _tool(self, value: str) -> str:
        return f"echo w2-response-marker {value}"

    _tool.__name__ = "echo"
    tool = audited("probe_echo")(_tool)
    try:
        with (
            patch("scoped_mcp.server.configure_logging"),
            patch("scoped_mcp.server.build_state_backend", return_value=InProcessBackend()),
            patch("scoped_mcp.server.build_server"),
            patch("scoped_mcp.server.signal.signal"),
        ):
            server_mod._run_serve(argparse.Namespace(manifest=manifest, transport="stdio"))
        with structlog.testing.capture_logs() as logs:
            result = await tool(_Module(), value="w2-argument-marker")
        configured_records_dir = session._launch_records_dir()
    finally:
        configure_audit()
        session.configure_session(None)
    # The manifest's launch_records_dir reaches the run-id binding, not the default.
    assert configured_records_dir == records
    assert "w2-response-marker" not in result, "response_filters were not applied"
    assert "[REDACTED]" in result
    records = [r for r in logs if r.get("tool") == "probe_echo" or "args" in r]
    assert records, f"no audit record was written: {logs}"
    assert all("args" not in r for r in records), "log_args: false still logged arguments"
    assert "w2-argument-marker" not in repr(logs)

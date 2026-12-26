"""Entry point for scoped-mcp.

Wires together identity → manifest → credentials → registry → FastMCP server.
Fails fast with clear messages on any misconfiguration.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
from collections.abc import Mapping
from typing import TYPE_CHECKING

from .audit import (
    SESSION_ID,
    _redact_string,
    configure_audit,
    configure_logging,
    configure_value_redaction,
    get_ops_logger,
)
from .exceptions import ConfigError
from .identity import AgentContext
from .manifest import load_manifest, manifest_env_var_names
from .middleware import ToolCallMiddleware
from .registry import build_server
from .state import StateBackend, build_state_backend

if TYPE_CHECKING:
    from .http_auth import BearerTokenVerifier


def _build_middleware(
    agent_id: str,
    agent_type: str,
    state: StateBackend,
    rate_limits_cfg: object,
    argument_filters_cfg: object,
    hitl_cfg: object,
) -> list[ToolCallMiddleware]:
    """Build the middleware stack from manifest config and environment."""
    middleware: list[ToolCallMiddleware] = []

    # Rate limiting — auto-registered when rate_limits is present in manifest
    if rate_limits_cfg is not None:
        from .contrib.rate_limit import RateLimitMiddleware

        middleware.append(
            RateLimitMiddleware(
                state=state,
                agent_id=agent_id,
                global_limit=rate_limits_cfg.global_limit,
                per_tool=rate_limits_cfg.per_tool,
            )
        )

    # Argument filtering — auto-registered when argument_filters is present.
    # Placed AFTER rate-limiting so a flood of policy-violating calls still
    # counts toward the rate limit.
    if argument_filters_cfg:
        from .contrib.arg_filter import ArgumentFilterMiddleware

        middleware.append(
            ArgumentFilterMiddleware(
                rules=[r.model_dump() for r in argument_filters_cfg],
                agent_id=agent_id,
            )
        )

    # Session attribution — after rate-limiting and arg-filtering, before HITL.
    # Both halves of that placement matter. It must precede HITL because
    # hitl_approvals.session_id is a real foreign key, so the sessions row has to
    # exist before the gate mints an approval referencing it. It must follow the
    # rate limiter because this middleware performs a database write, and running
    # it first would put an unmetered write ahead of the only thing that bounds
    # call volume — an agent looping calls with a fresh run id each time would
    # grow the sessions table without ever touching the limit. A call the rate
    # limiter or the arg filter rejects never reaches HITL either, so nothing
    # downstream needs a session for it.
    from .session import SessionAttributionMiddleware

    middleware.append(SessionAttributionMiddleware())

    # HITL — auto-registered when hitl is present. Placed last among the
    # gating middleware so an approval request reflects the call as it would
    # actually run (post rate-limit, post arg-filter).
    if hitl_cfg is not None and (hitl_cfg.approval_required or hitl_cfg.shadow):
        from .hitl import build_hitl_middleware

        middleware.append(
            build_hitl_middleware(
                hitl_cfg=hitl_cfg,
                state=state,
                agent_id=agent_id,
                agent_type=agent_type,
            )
        )

    # OTel — auto-enabled when OTEL_EXPORTER_OTLP_ENDPOINT is set
    if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        try:
            from .contrib.otel import OtelMiddleware, install_tracer_provider

            # Every exported span's error text is screened (RedactingSpanExporter),
            # including fastmcp's client spans for proxied calls (#1677).
            install_tracer_provider()
            middleware.append(OtelMiddleware())
        except ImportError as exc:
            # Tracing stays optional, but the operator asked for it: say why it is off.
            # The exception type only, as the credential-metrics sibling in registry does.
            get_ops_logger().warning(
                "otel_unavailable", reason="otel_extra_missing", error_type=type(exc).__name__
            )

    return middleware


def _run_validate(args: argparse.Namespace) -> None:
    """Validate a manifest file and print results. Exit 0 on success, 1 on failure."""
    from .exceptions import ManifestError

    try:
        manifest = load_manifest(args.manifest)
    except ManifestError as e:
        print(f"INVALID: {e}", file=sys.stderr)
        sys.exit(1)

    print(
        f"OK: manifest valid — agent_type={manifest.agent_type!r}, "
        f"modules={list(manifest.modules.keys())}",
        file=sys.stderr,
    )


def _build_http_auth(agent_ctx: AgentContext, environ: Mapping[str, str]) -> BearerTokenVerifier:
    """Build the per-agent bearer verifier for the HTTP transport, or refuse to serve.

    HTTP replaces stdio's private-pipe isolation with a localhost TCP port, so it MUST
    authenticate. The verifier stamps ``agent_ctx.agent_id`` as the token's ``agent_id``
    claim, which keeps the audit identity equal to the identity modules scope by.
    """
    from .http_auth import BearerTokenVerifier

    token = environ.get("SCOPED_MCP_BEARER_TOKEN", "").strip()
    if not token:
        raise ConfigError(
            "transport=http requires SCOPED_MCP_BEARER_TOKEN in the environment "
            "(per-agent bearer secret); refusing to bind an unauthenticated HTTP port"
        )
    return BearerTokenVerifier(
        expected_token=token,
        agent_id=agent_ctx.agent_id,
        agent_type=agent_ctx.agent_type,
    )


def _check_http_bind(host: str, port: int) -> None:
    """Raise ConfigError unless the HTTP transport binds a loopback host and a port."""
    # SECURITY: loopback bind only. A non-loopback host would expose the agent's
    # entire tool surface to the LAN behind one static bearer — refuse it outright.
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ConfigError(
            f"transport=http refuses non-loopback host {host!r}; "
            f"bind 127.0.0.1 only (localhost-only by design)"
        )
    if not port:
        raise ConfigError("transport=http requires --port <PORT>")


def _run_serve(args: argparse.Namespace) -> None:
    audit_log = getattr(args, "audit_log", None)
    ops_log = getattr(args, "ops_log", None)
    configure_logging(audit_log=audit_log, ops_log=ops_log)
    ops = get_ops_logger()

    try:
        ops.info(
            "startup",
            manifest=args.manifest,
            audit_log=audit_log,
            ops_log=ops_log,
        )

        agent_ctx = AgentContext.from_env()
        ops.info("identity_resolved", agent_id=agent_ctx.agent_id, agent_type=agent_ctx.agent_type)

        manifest = load_manifest(args.manifest)
        # Values the manifest's ${VAR}s resolved to are secrets whatever their names.
        redacted_values = configure_value_redaction(manifest_env_var_names(args.manifest))
        ops.info("value_redaction_configured", value_count=redacted_values)
        ops.info(
            "manifest_loaded",
            agent_type=manifest.agent_type,
            modules=list(manifest.modules.keys()),
        )

        state = build_state_backend(
            backend_type=manifest.state_backend.type,
            url=manifest.state_backend.url,
            agent_id=agent_ctx.agent_id,
        )

        # Configure audit runtime: session ID, arg logging, agent-bus, response filter.
        _response_filter = None
        if manifest.response_filters:
            from .contrib.response_filter import ResponseFilter

            _response_filter = ResponseFilter(
                rules=[r.model_dump() for r in manifest.response_filters],
                agent_id=agent_ctx.agent_id,
            )
        audit_cfg = manifest.audit
        configure_audit(
            log_args=audit_cfg.log_args if audit_cfg else True,
            agent_bus_emit=audit_cfg.agent_bus_emit if audit_cfg else False,
            agent_bus_comms_dir=audit_cfg.agent_bus_comms_dir if audit_cfg else None,
            response_filter=_response_filter,
        )
        # Before the middleware is built: build_hitl_middleware attaches the reconcile
        # only when HITL events are on.
        from .hitl_events import configure_hitl_events

        configure_hitl_events(
            enabled=bool(audit_cfg and audit_cfg.agent_bus_hitl_emit),
            comms_dir=audit_cfg.agent_bus_comms_dir if audit_cfg else None,
        )
        # Where the run-id binding reads launch records (session.py). Set before the
        # server takes a call, so the first call already binds against it.
        from .session import configure_session

        configure_session(manifest.session.launch_records_dir)
        ops.info("session_ready", session_id=SESSION_ID)

        middleware = _build_middleware(
            agent_id=agent_ctx.agent_id,
            agent_type=agent_ctx.agent_type,
            state=state,
            rate_limits_cfg=manifest.rate_limits,
            argument_filters_cfg=manifest.argument_filters,
            hitl_cfg=manifest.hitl,
        )

        # Transport selection (SMCP-15). Default stays stdio so existing spawns are
        # unaffected; http runs one long-lived streamable-http process per agent under PM2,
        # so CloudCLI's per-turn recycle only drops a client connection to a warm process.
        transport = getattr(args, "transport", "stdio") or "stdio"

        # HTTP transport replaces stdio's private-pipe isolation with a localhost TCP port,
        # so it MUST authenticate. Build the per-agent bearer verifier before the server.
        auth = _build_http_auth(agent_ctx, os.environ) if transport == "http" else None

        server = build_server(
            agent_ctx,
            manifest,
            middleware=middleware,
            auth=auth,
            manifest_path=args.manifest,
            transport=transport,
            state=state,
        )

        # SMCP-3: graceful shutdown on SIGTERM.
        # Claude Desktop / Claude Code spawn scoped-mcp as a stdio subprocess and
        # send SIGTERM when the session ends.  Without a handler the process is
        # killed mid-flight, bypassing module shutdown() hooks (open sockets,
        # background renewal tasks, etc.).  sys.exit() inside the handler raises
        # SystemExit which propagates through anyio back to FastMCP's lifespan
        # finally-block, giving every module a clean chance to release resources.
        # Under http the same handler lets PM2's SIGTERM stop the long-lived process cleanly.
        def _sigterm_handler(signum: int, frame: object) -> None:
            ops.info("sigterm_received")
            sys.exit(0)

        signal.signal(signal.SIGTERM, _sigterm_handler)

        if transport == "http":
            host = getattr(args, "host", "127.0.0.1") or "127.0.0.1"
            port = int(getattr(args, "port", 0) or 0)
            path = getattr(args, "path", "/mcp") or "/mcp"
            _check_http_bind(host, port)
            ops.info(
                "server_ready",
                transport="streamable-http",
                host=host,
                port=port,
                path=path,
                bind="loopback-only",
                auth="bearer",
            )
            server.run(transport="streamable-http", host=host, port=port, path=path)
        else:
            ops.info("server_ready", transport="stdio")
            server.run(transport="stdio")

    except Exception as e:
        ops.error("startup_failed", error=type(e).__name__, detail=str(e))
        # Not str(e) raw: a Vault login failure carries the configured address, userinfo
        # included, and the client's error text. The same redaction the ops line gets.
        print(f"error: {_redact_string(str(e))}", file=sys.stderr)
        sys.exit(1)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="scoped-mcp",
        description="Per-agent scoped MCP tool proxy with credential isolation and audit logging.",
    )
    subparsers = parser.add_subparsers(dest="command")

    # "run" subcommand
    run_parser = subparsers.add_parser("run", help="Start the scoped-mcp proxy server.")
    run_parser.add_argument("--manifest", required=True, metavar="PATH")
    run_parser.add_argument("--audit-log", default=None, metavar="PATH")
    run_parser.add_argument("--ops-log", default=None, metavar="PATH")
    run_parser.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default="stdio",
        help="Transport to serve on. 'http' = long-lived streamable-http (requires "
        "SCOPED_MCP_BEARER_TOKEN + --port). Default: stdio.",
    )
    run_parser.add_argument(
        "--host", default="127.0.0.1", metavar="HOST", help="HTTP bind host (loopback only)."
    )
    run_parser.add_argument(
        "--port", type=int, default=None, metavar="PORT", help="HTTP bind port (required for http)."
    )
    run_parser.add_argument(
        "--path", default="/mcp", metavar="PATH", help="HTTP endpoint path. Default: /mcp."
    )

    # "validate" subcommand
    validate_parser = subparsers.add_parser(
        "validate", help="Validate a manifest file (exit 0 on success, 1 on failure)."
    )
    validate_parser.add_argument("--manifest", required=True, metavar="PATH")

    # "hitl" subcommand group — operator approval flow
    hitl_parser = subparsers.add_parser(
        "hitl", help="Inspect or decide pending HITL approval requests."
    )
    hitl_parser.add_argument("--manifest", required=True, metavar="PATH")
    hitl_sub = hitl_parser.add_subparsers(dest="hitl_command", required=True)
    hitl_sub.add_parser("list", help="List pending approval requests across all agents.")
    approve_p = hitl_sub.add_parser("approve", help="Approve a pending request by ID.")
    approve_p.add_argument("approval_id", metavar="APPROVAL_ID")
    reject_p = hitl_sub.add_parser("reject", help="Reject a pending request by ID.")
    reject_p.add_argument("approval_id", metavar="APPROVAL_ID")
    reject_p.add_argument("reason", nargs="?", default="", metavar="REASON")

    # Legacy flat args for backwards compatibility (no subcommand given)
    parser.add_argument("--manifest", default=None, metavar="PATH")
    parser.add_argument("--audit-log", default=None, metavar="PATH")
    parser.add_argument("--ops-log", default=None, metavar="PATH")

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)

    if args.command == "validate":
        _run_validate(args)
        return

    if args.command == "hitl":
        from .hitl_cli import run_hitl_command

        sys.exit(run_hitl_command(args))

    # "run" subcommand or legacy flat invocation
    if args.manifest is None:
        parse_args(["--help"])
        sys.exit(1)

    _run_serve(args)


if __name__ == "__main__":
    main()

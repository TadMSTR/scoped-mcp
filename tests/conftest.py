"""Shared test fixtures for scoped-mcp tests."""

from __future__ import annotations

import os
import socket

import pytest

from scoped_mcp import registry_db
from scoped_mcp.identity import AgentContext

# Variables that point the code at a live outbound sink. Prefixes are matched at fixture
# time, so a sink added later in the same family is covered without an edit here.
OUTBOUND_ENV_PREFIXES = ("SCOPED_MCP_ALERT_", "OTEL_EXPORTER_OTLP_")
OUTBOUND_ENV_NAMES = (
    "AGENT_REGISTRY_DSN",
    "MATRIX_HOMESERVER",
    "MATRIX_ACCESS_TOKEN",
    "VAULT_ROLE_ID",
    "VAULT_SECRET_ID",
    # Not a sink itself, but it lets a failed renewal reach the real AppRole login.
    "SCOPED_MCP_VAULT_REAUTH",
)


@pytest.fixture(autouse=True)
def _no_real_outbound_sink(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear every variable that configures a live outbound sink before each test.

    ops_alert reads its sink config fresh from os.environ on every send, so any test that
    reaches send_ops_alert (a degraded module init, a staleness transition) posted a real
    alert whenever the environment carried the variables. Every headless agent session
    does: one full run sent 11 alerts to the live sink (vikunja#1685). vikunja#604 fixed
    this for test_ops_alert.py only; this covers the whole suite.

    The same holds for AGENT_REGISTRY_DSN (the HITL tests opened a pool to the live agent
    registry and issued approval writes) and the OTLP exporter (test spans to the live
    collector), and for the HITL Matrix notifier and the Vault AppRole login, which no test
    reaches today but which read the same way. The registry pool is a process-wide
    singleton, so it is reset as well: a pool built before the variable was cleared would
    otherwise be reused.

    Tests that need a sink set one with monkeypatch.setenv, which runs after this.
    """
    for name in list(os.environ):
        if name.startswith(OUTBOUND_ENV_PREFIXES) or name in OUTBOUND_ENV_NAMES:
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(registry_db, "_registry", None)
    monkeypatch.setattr(registry_db, "_init_lock", None)


@pytest.fixture(autouse=True)
def _no_value_redaction_leak():
    """Reset the process-wide redaction state after every test.

    configure_logging() builds the value set from the real environment and installs a
    redacting LogRecord factory. Either, left behind by one test, would silently change
    what the next one logs. It also sets the root logger to DEBUG, which the tests that call
    it restore handlers for but not the level (vikunja#1219, CodeRabbit CR-01/CR-04).
    """
    import logging

    factory = logging.getLogRecordFactory()
    root_level = logging.getLogger().level
    yield
    from scoped_mcp.audit import configure_value_redaction

    configure_value_redaction(environ={})
    logging.setLogRecordFactory(factory)
    logging.getLogger().setLevel(root_level)


@pytest.fixture
def agent_ctx() -> AgentContext:
    """A default mock AgentContext for tests."""
    return AgentContext(agent_id="test-agent-1", agent_type="research")


@pytest.fixture
def other_agent_ctx() -> AgentContext:
    """A second agent — used in cross-agent isolation tests."""
    return AgentContext(agent_id="test-agent-2", agent_type="build")


@pytest.fixture
def mock_credentials() -> dict[str, str]:
    """Placeholder credentials that satisfy required_credentials checks."""
    return {
        "EXAMPLE_TOKEN": "EXAMPLE_TOKEN_VALUE",
        "EXAMPLE_URL": "http://test.localhost",
    }


def _dragonfly_reachable() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 6379), timeout=1):
            return True
    except OSError:
        return False


@pytest.fixture
def dragonfly_backend():
    """DragonflyBackend connected to DB 15 on localhost:6379."""
    if not _dragonfly_reachable():
        pytest.skip("Dragonfly not available on localhost:6379")
    try:
        from scoped_mcp.state_dragonfly import DragonflyBackend
    except ImportError:
        pytest.skip("redis-py not installed — install scoped-mcp[dragonfly]")
    return DragonflyBackend(url="redis://localhost:6379/15", agent_id="test-agent")


@pytest.fixture
async def redis_client():
    """Raw aioredis client for DB 15 — for hitl_cli injection tests."""
    if not _dragonfly_reachable():
        pytest.skip("Dragonfly not available on localhost:6379")
    try:
        import redis.asyncio as aioredis
    except ImportError:
        pytest.skip("redis-py not installed — install scoped-mcp[dragonfly]")
    client = aioredis.from_url("redis://localhost:6379/15", decode_responses=True)
    yield client
    await client.aclose()

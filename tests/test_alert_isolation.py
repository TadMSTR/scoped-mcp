"""The suite never reaches a real ops-alert sink, whatever the environment carries.

Regression test for the conftest fixture _no_real_ops_alert_sink (vikunja#1685): a full
run in an environment with SCOPED_MCP_ALERT_* set sent 11 real alerts.
"""

from __future__ import annotations

import os

import httpx
import pytest

from scoped_mcp import ops_alert
from scoped_mcp.ops_alert import alerting_configured, send_ops_alert

ALERT_ENV_PREFIX = "SCOPED_MCP_ALERT_"

# A live-looking config for both sinks, plus a name no sink reads yet: the fixture must
# clear by prefix, not by a list of the sinks that exist today.
_LEAKED_ENV = {
    "SCOPED_MCP_ALERT_NTFY_URL": "http://127.0.0.1:9/leak",
    "SCOPED_MCP_ALERT_NTFY_TOKEN": "leak-token",
    "SCOPED_MCP_ALERT_MATRIX_HOMESERVER": "http://127.0.0.1:9",
    "SCOPED_MCP_ALERT_MATRIX_TOKEN": "leak-token",
    "SCOPED_MCP_ALERT_MATRIX_ROOM": "!leak:example.com",
    "SCOPED_MCP_ALERT_FUTURE_SINK_URL": "http://127.0.0.1:9/future",
}


@pytest.fixture(scope="module", autouse=True)
def _leaked_alert_env():
    """Set the alert variables before the function-scoped autouse fixture runs.

    Module scope is set up before any function-scoped fixture, so this stands in for an
    operator shell or agent session that exported the variables before pytest started.
    """
    with pytest.MonkeyPatch.context() as mp:
        for name, value in _LEAKED_ENV.items():
            mp.setenv(name, value)
        yield


def test_no_alert_variable_is_visible_to_a_test() -> None:
    leaked = sorted(n for n in os.environ if n.startswith(ALERT_ENV_PREFIX))
    assert leaked == []
    assert alerting_configured() is False


async def test_send_ops_alert_does_not_touch_the_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # send_ops_alert swallows every exception, so a client that raises would pass
    # silently. Record construction instead and assert on the record.
    constructed: list[object] = []

    class _RecordingClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            constructed.append(kwargs)
            raise AssertionError("ops_alert built an HTTP client")

    monkeypatch.setattr(httpx, "AsyncClient", _RecordingClient)

    assert await send_ops_alert("x", {}) is False
    assert constructed == []


async def test_every_variable_ops_alert_reads_has_the_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The fixture clears by prefix, so a sink read under any other name would escape it.
    # Record what a send actually reads rather than trusting the module's naming, so a
    # new sink is caught however its variable is spelled or looked up.
    reads: list[str] = []

    class _RecordingEnviron(dict):
        def get(self, key, default=None):
            reads.append(key)
            return super().get(key, default)

        def __getitem__(self, key):
            reads.append(key)
            return super().__getitem__(key)

        def __contains__(self, key):
            reads.append(key)
            return super().__contains__(key)

    monkeypatch.setattr(ops_alert.os, "environ", _RecordingEnviron(os.environ))

    alerting_configured()
    await send_ops_alert("x", {})

    assert reads
    assert [k for k in reads if not k.startswith(ALERT_ENV_PREFIX)] == []

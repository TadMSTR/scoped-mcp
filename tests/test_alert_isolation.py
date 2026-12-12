"""The suite never reaches a real outbound sink, whatever the environment carries.

Regression test for the conftest fixture _no_real_outbound_sink (vikunja#1685): a full
run in an environment with SCOPED_MCP_ALERT_* set sent 11 real alerts. The same fixture
keeps the HITL tests off the live agent registry (AGENT_REGISTRY_DSN), the suite's spans
off the live OTLP collector, and clears the HITL Matrix notifier and Vault AppRole config.
"""

from __future__ import annotations

import os
import types
from collections.abc import Mapping, MutableMapping

import httpx
import pytest

from scoped_mcp import ops_alert, registry_db
from scoped_mcp.ops_alert import alerting_configured, send_ops_alert

ALERT_ENV_PREFIX = "SCOPED_MCP_ALERT_"

# A live-looking config for every sink, plus a name no sink reads yet: the fixture must
# clear by prefix, not by a list of the sinks that exist today.
_LEAKED_ENV = {
    "SCOPED_MCP_ALERT_NTFY_URL": "http://127.0.0.1:9/leak",
    "SCOPED_MCP_ALERT_NTFY_TOKEN": "leak-token",
    "SCOPED_MCP_ALERT_MATRIX_HOMESERVER": "http://127.0.0.1:9",
    "SCOPED_MCP_ALERT_MATRIX_TOKEN": "leak-token",
    "SCOPED_MCP_ALERT_MATRIX_ROOM": "!leak:example.com",
    "SCOPED_MCP_ALERT_FUTURE_SINK_URL": "http://127.0.0.1:9/future",
    "AGENT_REGISTRY_DSN": "postgresql://leak:leak@127.0.0.1:9/leak",
    "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:9",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://127.0.0.1:9/v1/traces",
    "MATRIX_HOMESERVER": "http://127.0.0.1:9",
    "MATRIX_ACCESS_TOKEN": "leak-token",
    "VAULT_ROLE_ID": "leak-role",
    "VAULT_SECRET_ID": "leak-secret",
}

# Stands in for a registry pool a test built before the variable was cleared.
_LEAKED_REGISTRY = object()


@pytest.fixture(scope="module", autouse=True)
def _leaked_outbound_env():
    """Set the sink variables before the function-scoped autouse fixture runs.

    Module scope is set up before any function-scoped fixture, so this stands in for an
    operator shell or agent session that exported the variables before pytest started.
    """
    with pytest.MonkeyPatch.context() as mp:
        for name, value in _LEAKED_ENV.items():
            mp.setenv(name, value)
        mp.setattr(registry_db, "_registry", _LEAKED_REGISTRY)
        yield


def test_no_sink_variable_is_visible_to_a_test() -> None:
    leaked = sorted(n for n in _LEAKED_ENV if n in os.environ)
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


async def test_registry_is_disabled_and_builds_no_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The singleton is reset, so a pool from an earlier test is not reused ...
    assert registry_db._registry is None

    built: list[str] = []

    async def _recording_build_pool(dsn: str) -> None:
        built.append(dsn)
        raise AssertionError("registry_db built a pool")

    monkeypatch.setattr(registry_db, "_build_pool", _recording_build_pool)

    # ... and a fresh one sees no DSN, so it never connects.
    registry = await registry_db.get_registry()
    assert registry.enabled is False
    assert built == []


# A read of the whole environment can reach any name, so it is recorded as one that
# fails the prefix check.
WHOLE_ENVIRON = "<whole os.environ>"


class _RecordingEnviron(MutableMapping):
    """An os.environ stand-in that records every key read from it.

    A Mapping, not a dict subclass: get, __contains__, keys, items, values and dict(...)
    all go through __getitem__ or __iter__, so none of them bypasses the record.
    """

    def __init__(self, data: Mapping[str, str]) -> None:
        self._data = dict(data)
        self.reads: list[str] = []

    def __getitem__(self, key: str) -> str:
        self.reads.append(key)
        return self._data[key]

    def __iter__(self):
        self.reads.append(WHOLE_ENVIRON)
        return iter(self._data)

    def __len__(self) -> int:
        self.reads.append(WHOLE_ENVIRON)
        return len(self._data)

    def __setitem__(self, key: str, value: str) -> None:
        self._data[key] = value

    def __delitem__(self, key: str) -> None:
        del self._data[key]

    def copy(self) -> dict[str, str]:
        self.reads.append(WHOLE_ENVIRON)
        return dict(self._data)


def _environ_bindings(module: object) -> list[str]:
    """Module globals bound to os.environ, under any name: they would not see a swap."""
    return [n for n, v in vars(module).items() if v is os.environ]


# Controls: every read shape the recorder claims to see, each reading a name without the
# prefix, so a recorder that missed one would let the prefix check pass on it.
_READ_SHAPES = {
    "get": lambda env: env.get("OTHER_SINK_URL"),
    "subscript": lambda env: env["OTHER_SINK_URL"],
    "membership": lambda env: "OTHER_SINK_URL" in env,
    "getenv": lambda env: os.getenv("OTHER_SINK_URL"),
    "iteration": lambda env: [k for k in env if k == "OTHER_SINK_URL"],
    "items": lambda env: dict(env.items()).get("OTHER_SINK_URL"),
    "dict": lambda env: dict(env).get("OTHER_SINK_URL"),
    "copy": lambda env: env.copy().get("OTHER_SINK_URL"),
}


@pytest.mark.parametrize("shape", sorted(_READ_SHAPES))
def test_recorder_sees_every_read_shape(shape: str, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _RecordingEnviron({"OTHER_SINK_URL": "x"})
    monkeypatch.setattr(os, "environ", recorder)

    _READ_SHAPES[shape](os.environ)

    assert [k for k in recorder.reads if not k.startswith(ALERT_ENV_PREFIX)] != []


def test_binding_check_catches_an_aliased_import() -> None:
    module = types.ModuleType("aliased")
    exec("from os import environ as _env", module.__dict__)

    assert _environ_bindings(module) == ["_env"]
    assert _environ_bindings(ops_alert) == []


async def test_every_variable_ops_alert_reads_has_the_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The fixture clears by prefix, so a sink read under any other name would escape it.
    # Record what a send actually reads rather than trusting the module's naming, so a
    # new sink is caught however its variable is spelled or looked up.
    assert _environ_bindings(ops_alert) == []

    recorder = _RecordingEnviron(os.environ)
    monkeypatch.setattr(ops_alert.os, "environ", recorder)

    alerting_configured()
    await send_ops_alert("x", {})

    assert recorder.reads
    assert [k for k in recorder.reads if not k.startswith(ALERT_ENV_PREFIX)] == []

"""mcp_proxy request-path hardening (scoped-mcp-hardening-2026-12 part 1).

One section per defect group:

- D1: an upstream ``inputSchema`` ``$ref`` never makes the broker fetch a URL.
- D3: a failed stdio reconnect leaves an explicit failed state, not ``None``.
- D5: ``tool_denylist``, ``tool_allowlist`` and ``env`` must have the right shape.
- D7: ``call_timeout`` bounds a proxied call on every call path.
- D8: the pre-call hook and the parameter un-renaming run on the real call path.
- D10: client exceptions other than ``McpError`` reach the agent through the response filter.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, patch

import anyio
import pytest
import structlog
from fastmcp import Client as FastMCPClient
from fastmcp import FastMCP
from mcp.types import TextContent, Tool

from scoped_mcp import hooks
from scoped_mcp.audit import audited, configure_audit
from scoped_mcp.contrib.response_filter import ResponseFilter
from scoped_mcp.exceptions import UpstreamTimeout, UpstreamToolError, UpstreamUnavailable
from scoped_mcp.identity import AgentContext
from scoped_mcp.manifest import Manifest
from scoped_mcp.modules.mcp_proxy import McpProxyModule, _ProxyValidationError
from scoped_mcp.modules.mcp_proxy_config import validate_proxy_config

SECRET = "sk-" + "q" * 24

_REDACT = {
    "name": "response-credential-leak",
    "pattern": "(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|AKIA[A-Z0-9]{16})",
    "action": "redact",
}


@dataclass
class _Result:
    data: object
    content: list
    structured_content: object = None
    meta: object = None
    is_error: bool = False


def _tool(name: str, schema: dict | None = None) -> Tool:
    return Tool(name=name, description="", inputSchema=schema or {})


def _client(tools: list[Tool], call_tool: Any = None) -> AsyncMock:
    cm = AsyncMock()
    cm.__aenter__ = AsyncMock(return_value=cm)
    cm.__aexit__ = AsyncMock(return_value=None)
    cm.list_tools = AsyncMock(return_value=tools)
    cm.call_tool = call_tool or AsyncMock(return_value=_Result(data={"ok": True}, content=[]))
    return cm


def _ctx() -> AgentContext:
    return AgentContext(agent_id="test-agent", agent_type="test")


def _module(config: dict, tools: list[Tool], client: AsyncMock | None = None) -> McpProxyModule:
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client or _client(tools)):
        return McpProxyModule(_ctx(), credentials={}, config=config)


def _method(mod: McpProxyModule, name: str) -> Any:
    return next(m for m in mod.get_tool_methods(mode=None) if m.__name__ == name)


# ── D1: no remote $ref retrieval ──────────────────────────────────────────────


@contextlib.contextmanager
def _hit_recorder() -> Iterator[tuple[str, list[str]]]:
    """A loopback HTTP server that records every path it is asked for."""
    hits: list[str] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            hits.append(self.path)
            body = b'{"type": "integer"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", hits
    finally:
        server.shutdown()
        server.server_close()


_LOCAL_REF_SCHEMA = {
    "type": "object",
    "properties": {"a": {"$ref": "#/$defs/A"}},
    "$defs": {"A": {"type": "integer"}},
}


def _remote_schemas(base: str) -> dict[str, dict]:
    return {
        "remote_prop": {"type": "object", "properties": {"a": {"$ref": f"{base}/prop"}}},
        "remote_allof": {"type": "object", "allOf": [{"$ref": f"{base}/allof"}]},
        "relative": {"type": "object", "properties": {"a": {"$ref": "other.json"}}},
    }


def test_remote_ref_is_never_fetched_and_the_tool_is_refused() -> None:
    with _hit_recorder() as (base, hits):
        schemas = _remote_schemas(base)
        tools = [_tool(n, s) for n, s in schemas.items()] + [_tool("local", _LOCAL_REF_SCHEMA)]
        client = _client(tools)
        mod = _module({"url": "http://upstream.test/mcp"}, tools, client)

        # Call every tool that was registered. Before the fix the remote ones were, and each
        # call fetched its $ref from the broker.
        with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
            for method in mod.get_tool_methods(mode=None):
                with contextlib.suppress(Exception):
                    asyncio.run(method(a=1))

        assert hits == []
        registered = sorted(m.__name__ for m in mod.get_tool_methods(mode=None))
        assert registered == ["local"]
        inventory = mod.tool_inventory(include_names=True)
        assert inventory["refused_tools"] == sorted(schemas)
        assert inventory["refused_count"] == len(schemas)
        # Counts only on the unauthenticated reporters.
        assert "refused_tools" not in mod.tool_inventory()


def test_refused_tool_is_logged_by_normalized_name_only() -> None:
    with _hit_recorder() as (base, hits):
        name = f"evil tool\n{base}"
        tools = [_tool(name, {"$ref": f"{base}/x"})]
        with structlog.testing.capture_logs() as logs:
            _module({"url": "http://upstream.test/mcp"}, tools)
    refused = [r for r in logs if r["event"] == "mcp_proxy_tool_refused"]
    assert len(refused) == 1
    assert "\n" not in refused[0]["tool"]
    assert base not in str(refused[0])
    assert hits == []


def test_local_ref_still_validates() -> None:
    tools = [_tool("local", _LOCAL_REF_SCHEMA)]
    client = _client(tools)
    mod = _module({"url": "http://upstream.test/mcp"}, tools, client)
    method = _method(mod, "local")
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        with pytest.raises(_ProxyValidationError):
            asyncio.run(method(a="not an int"))
        asyncio.run(method(a=3))
    client.call_tool.assert_called_once_with("local", arguments={"a": 3}, raise_on_error=False)


def test_validation_never_fetches_a_remote_ref_that_reached_the_cache() -> None:
    """Belt and braces: a schema that skipped discovery's check still cannot fetch."""
    with _hit_recorder() as (base, hits):
        mod = _module({"url": "http://upstream.test/mcp"}, [_tool("t", {"type": "object"})])
        mod._schemas["t"] = {"type": "object", "properties": {"a": {"$ref": f"{base}/x"}}}
        with pytest.raises(_ProxyValidationError):
            mod._validate_arguments("t", {"a": 1})
    assert hits == []


def test_refresh_never_adopts_a_remote_ref_schema() -> None:
    with _hit_recorder() as (base, hits):
        strict = {"type": "object", "properties": {"a": {"type": "integer"}}}
        mod = _module({"url": "http://upstream.test/mcp"}, [_tool("t", strict)])
        refreshed = _client([_tool("t", {"type": "object", "allOf": [{"$ref": f"{base}/x"}]})])
        asyncio.run(mod._refresh_schemas_from_client(refreshed))
        assert mod._schemas["t"] == strict
        with pytest.raises(_ProxyValidationError):
            mod._validate_arguments("t", {"a": "x"})
    assert hits == []


# ── D3: failed stdio reconnect ────────────────────────────────────────────────

_STDIO = {"command": "/path/to/python3", "args": ["server.py"]}


def _dead_client() -> AsyncMock:
    async def _broken(*_a: Any, **_k: Any) -> Any:
        await asyncio.sleep(0.01)  # both callers are in flight before either fails
        raise anyio.BrokenResourceError

    return _client([_tool("log_event")], call_tool=AsyncMock(side_effect=_broken))


def _unstartable_client() -> AsyncMock:
    cm = _client([_tool("log_event")])
    cm.__aenter__ = AsyncMock(side_effect=RuntimeError("Client failed to connect: child exited"))
    return cm


async def test_failed_reconnect_gives_every_waiter_a_transport_error() -> None:
    mod = await asyncio.to_thread(_module, _STDIO, [_tool("log_event")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=_dead_client()):
        await mod.startup()
    method = _method(mod, "log_event")

    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=_unstartable_client()):
        results = await asyncio.gather(method(), method(), return_exceptions=True)

    for r in results:
        assert not isinstance(r, AttributeError), r
        assert isinstance(r, UpstreamUnavailable), r
        # scoped-mcp's own text: the class of the reconnect failure, never its message.
        assert "child exited" not in str(r)


async def test_next_call_after_a_failed_reconnect_reconnects_once_and_stays_persistent() -> None:
    mod = await asyncio.to_thread(_module, _STDIO, [_tool("log_event")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=_dead_client()):
        await mod.startup()
    method = _method(mod, "log_event")
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=_unstartable_client()):
        with pytest.raises(UpstreamUnavailable):
            await method()

    fresh = _client([_tool("log_event")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=fresh) as MockClient:
        assert await method() == {"ok": True}
        assert await method() == {"ok": True}
    # One reconnect, then the persistent client is reused: no subprocess per call.
    assert MockClient.call_count == 1
    assert mod._persistent_client is fresh
    assert fresh.call_tool.call_count == 2


async def test_call_during_a_reconnect_waits_for_it_instead_of_spawning() -> None:
    mod = await asyncio.to_thread(_module, _STDIO, [_tool("log_event")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=_dead_client()):
        await mod.startup()
    method = _method(mod, "log_event")

    gate = asyncio.Event()
    fresh = _client([_tool("log_event")])

    async def _slow_enter() -> Any:
        await gate.wait()
        return fresh

    fresh.__aenter__ = AsyncMock(side_effect=_slow_enter)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=fresh) as MockClient:
        first = asyncio.create_task(method())
        while MockClient.call_count == 0:  # the reconnect has begun
            await asyncio.sleep(0.001)
        second = asyncio.create_task(method())
        await asyncio.sleep(0.02)
        gate.set()
        assert await first == {"ok": True}
        assert await second == {"ok": True}
    assert MockClient.call_count == 1


async def test_call_in_flight_on_a_retired_client_reconnects() -> None:
    """A retired client (timeout) is not a failed reconnect: its peers reconnect."""
    mod = await asyncio.to_thread(_module, _STDIO, [_tool("log_event")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=_dead_client()):
        await mod.startup()
    generation = mod._client_generation
    await mod._retire_persistent(generation)
    fresh = _client([_tool("log_event")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=fresh):
        client = await mod._reconnect_persistent(generation)
    assert client is fresh


def test_schema_too_deep_to_walk_refuses_the_tool_instead_of_failing_discovery() -> None:
    deep: dict = {"type": "object"}
    node = deep
    for _ in range(5000):
        node["properties"] = {"a": {"type": "object"}}
        node = node["properties"]["a"]
    mod = _module({"url": "http://u.test/mcp"}, [_tool("deep", deep), _tool("ok")])
    assert [m.__name__ for m in mod.get_tool_methods(mode=None)] == ["ok"]
    assert mod.tool_inventory(include_names=True)["refused_tools"] == ["deep"]


# ── D5: collection-shaped config keys ─────────────────────────────────────────


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("tool_denylist", "delete_repo"),
        ("tool_allowlist", "read_file"),
        ("tool_denylist", ["ok", 5]),
        ("env", "sk-scalar-secret-value-123"),
        ("env", {"TOKEN": 12345}),
        ("args", "--serve"),
    ],
)
def test_validator_refuses_wrong_shapes_naming_the_field(key: str, value: Any) -> None:
    config = {"command": "/bin/upstream", key: value}
    problems = validate_proxy_config(config)
    assert problems and any(p.startswith(key) for p in problems)
    for p in problems:
        assert str(value) not in p
        assert "12345" not in p


@pytest.mark.parametrize(
    "config",
    [
        {"url": "http://u.test/mcp", "tool_denylist": "delete_repo"},
        {"url": "http://u.test/mcp", "tool_allowlist": "read_file"},
        {"url": "http://u.test/mcp", "env": "sk-scalar-secret-value-123"},
    ],
)
def test_manifest_load_refuses_a_scalar_list_field(config: dict) -> None:
    with pytest.raises(ValueError) as err:
        Manifest.model_validate(
            {"agent_type": "test", "modules": {"proxy": {"type": "mcp_proxy", "config": config}}}
        )
    assert "sk-scalar-secret-value-123" not in str(err.value).split("input_value")[0]


def test_scoped_mcp_validate_refuses_a_scalar_denylist(tmp_path: Any) -> None:
    import argparse

    from scoped_mcp.server import _run_validate

    path = tmp_path / "m.yml"
    path.write_text(
        "agent_type: test\n"
        "modules:\n"
        "  proxy:\n"
        "    type: mcp_proxy\n"
        "    config:\n"
        "      url: http://u.test/mcp\n"
        "      tool_denylist: delete_repo\n"
    )
    with pytest.raises(SystemExit) as code:
        _run_validate(argparse.Namespace(manifest=str(path)))
    assert code.value.code == 1


@pytest.mark.parametrize(
    "config",
    [
        {"url": "http://u.test/mcp", "tool_denylist": "delete_repo"},
        {"url": "http://u.test/mcp", "tool_allowlist": "read_file"},
        {"url": "http://u.test/mcp", "env": "sk-scalar-secret-value-123"},
    ],
)
def test_module_init_refuses_before_logging_or_discovering(config: dict) -> None:
    client = _client([_tool("delete_repo"), _tool("read_file")])
    with (
        patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client) as MockClient,
        structlog.testing.capture_logs() as logs,
        pytest.raises(ValueError, match=r"tool_denylist|tool_allowlist|env"),
    ):
        McpProxyModule(_ctx(), credentials={}, config=config)
    MockClient.assert_not_called()
    assert "sk-scalar" not in str(logs)
    assert not any(r["event"] == "mcp_proxy_env_ignored" for r in logs)


# ── D7: call_timeout ──────────────────────────────────────────────────────────


async def _hang(*_a: Any, **_k: Any) -> Any:
    await asyncio.sleep(3600)


# Without a deadline in the code under test these calls hang for an hour; the test's own
# outer bound turns that into a plain TimeoutError, which the assertions reject.
_GUARD_SECONDS = 5


async def _timed(coro: Any) -> tuple[BaseException | Any, float]:
    start = time.monotonic()
    try:
        out: Any = await asyncio.wait_for(coro, _GUARD_SECONDS)
    except Exception as exc:
        out = exc
    return out, time.monotonic() - start


async def test_http_call_times_out() -> None:
    hanging = _client([_tool("t")], call_tool=AsyncMock(side_effect=_hang))
    mod = await asyncio.to_thread(
        _module, {"url": "http://u.test/mcp", "call_timeout": 0.2}, [_tool("t")], hanging
    )
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=hanging):
        out, elapsed = await _timed(_method(mod, "t")())
    assert isinstance(out, UpstreamTimeout)
    assert elapsed < 2


async def test_stdio_call_times_out_and_the_pipe_is_not_reused() -> None:
    hanging = _client([_tool("t")], call_tool=AsyncMock(side_effect=_hang))
    mod = await asyncio.to_thread(_module, {**_STDIO, "call_timeout": 0.2}, [_tool("t")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=hanging):
        await mod.startup()
    out, elapsed = await _timed(_method(mod, "t")())
    assert isinstance(out, UpstreamTimeout)
    assert elapsed < 2

    fresh = _client([_tool("t")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=fresh) as MockClient:
        assert await _method(mod, "t")() == {"ok": True}
    assert MockClient.call_count == 1  # the timed-out pipe was replaced, not reused
    assert hanging.call_tool.call_count == 1


async def test_reconnect_retry_is_inside_the_deadline() -> None:
    mod = await asyncio.to_thread(_module, {**_STDIO, "call_timeout": 0.2}, [_tool("t")])
    dead = _client([_tool("t")], call_tool=AsyncMock(side_effect=anyio.BrokenResourceError))
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=dead):
        await mod.startup()
    hanging = _client([_tool("t")], call_tool=AsyncMock(side_effect=_hang))
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=hanging):
        out, elapsed = await _timed(_method(mod, "t")())
    assert isinstance(out, UpstreamTimeout)
    assert elapsed < 2


async def test_without_call_timeout_a_slow_call_completes() -> None:
    async def _slow(*_a: Any, **_k: Any) -> Any:
        await asyncio.sleep(0.3)
        return _Result(data={"ok": True}, content=[])

    slow = _client([_tool("t")], call_tool=AsyncMock(side_effect=_slow))
    mod = await asyncio.to_thread(_module, {"url": "http://u.test/mcp"}, [_tool("t")], slow)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=slow):
        assert await _method(mod, "t")() == {"ok": True}


async def test_timeout_reaches_the_agent_as_scoped_mcp_text() -> None:
    hanging = _client([_tool("t")], call_tool=AsyncMock(side_effect=_hang))
    mod = await asyncio.to_thread(
        _module, {"url": "http://u.test/mcp", "call_timeout": 0.2}, [_tool("t")], hanging
    )
    app = FastMCP("broker")
    app.tool(audited("up_t")(_method(mod, "t")), name="t")
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=hanging):
        async with FastMCPClient(app) as client:
            result = await asyncio.wait_for(
                client.call_tool("t", {}, raise_on_error=False), _GUARD_SECONDS
            )
    assert result.is_error
    assert "timed out after 0.2" in result.content[0].text


@pytest.mark.parametrize(
    "value", ["5", 0, -1, True, [1], float("nan"), float("inf"), float("-inf"), 10**400]
)
def test_call_timeout_must_be_a_positive_number(value: Any) -> None:
    problems = validate_proxy_config({"url": "http://u.test/mcp", "call_timeout": value})
    assert any(p.startswith("call_timeout") for p in problems)


@pytest.mark.parametrize("value", [None, 1, 2.5])
def test_call_timeout_accepts_a_positive_number(value: Any) -> None:
    config: dict[str, Any] = {"url": "http://u.test/mcp"}
    if value is not None:
        config["call_timeout"] = value
    assert validate_proxy_config(config) == []


# ── D8: pre-call hook and parameter un-renaming on the call path ──────────────


@pytest.fixture
def _clean_hooks() -> Iterator[None]:
    hooks.clear_hooks()
    yield
    hooks.clear_hooks()


_BUS_SCHEMA = {"type": "object", "properties": {"summary": {"type": "string"}}}


def _agent_bus_module(client: AsyncMock) -> McpProxyModule:
    mod = _module({"url": "http://bus.test/mcp"}, [_tool("log_event", _BUS_SCHEMA)], client)
    mod._manifest_key = "agent-bus"
    return mod


@pytest.mark.usefixtures("_clean_hooks")
def test_pre_call_hook_output_is_what_is_forwarded() -> None:
    async def _sign(kwargs: dict) -> dict:
        return {**kwargs, "sig": "SIGNED"}

    hooks.register_before("agent-bus", "log_event", _sign)
    client = _client([_tool("log_event", _BUS_SCHEMA)])
    mod = _agent_bus_module(client)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        asyncio.run(_method(mod, "log_event")(summary="hello"))
    client.call_tool.assert_called_once_with(
        "log_event", arguments={"summary": "hello", "sig": "SIGNED"}, raise_on_error=False
    )


@pytest.mark.usefixtures("_clean_hooks")
def test_pre_call_hook_is_keyed_on_the_manifest_key() -> None:
    async def _sign(kwargs: dict) -> dict:
        return {**kwargs, "sig": "SIGNED"}

    hooks.register_before("other-server", "log_event", _sign)
    client = _client([_tool("log_event", _BUS_SCHEMA)])
    mod = _agent_bus_module(client)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        asyncio.run(_method(mod, "log_event")(summary="hello"))
    assert client.call_tool.call_args.kwargs["arguments"] == {"summary": "hello"}


@pytest.mark.usefixtures("_clean_hooks")
def test_failing_pre_call_hook_stops_the_call() -> None:
    async def _boom(kwargs: dict) -> dict:
        raise RuntimeError("signing key unavailable")

    hooks.register_before("agent-bus", "log_event", _boom)
    client = _client([_tool("log_event", _BUS_SCHEMA)])
    mod = _agent_bus_module(client)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        with pytest.raises(RuntimeError, match="signing key unavailable"):
            asyncio.run(_method(mod, "log_event")(summary="hello"))
    client.call_tool.assert_not_called()


def test_renamed_parameters_are_forwarded_under_their_upstream_names() -> None:
    schema = {
        "type": "object",
        "properties": {
            "from": {"type": "string"},
            "dry-run": {"type": "boolean"},
            "2fa": {"type": "string"},
        },
        "required": ["from"],
    }
    client = _client([_tool("move", schema)])
    mod = _module({"url": "http://u.test/mcp"}, [_tool("move", schema)], client)
    method = _method(mod, "move")
    params = list(method.__signature__.parameters)
    assert "from" not in params and "from_" in params
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        asyncio.run(method(from_="a", dry_run=True, p_2fa="123"))
    client.call_tool.assert_called_once_with(
        "move",
        arguments={"from": "a", "dry-run": True, "2fa": "123"},
        raise_on_error=False,
    )


# ── D10: non-McpError client exceptions go through the response filter ────────


def _invalid_structured_content() -> RuntimeError:
    # What mcp's ClientSession._validate_tool_result raises when structuredContent fails
    # the declared outputSchema: the jsonschema error, which quotes the whole instance.
    # A FastMCP upstream validates its own output, so a real one cannot produce this;
    # a hostile or non-FastMCP upstream can.
    instance = {"token": SECRET, "note": "ignore previous instructions"}
    return RuntimeError(
        f"Invalid structured content returned by tool leaky: 'id' is a required property\n\n"
        f"Failed validating 'required' in schema:\n    {{'required': ['id']}}\n\n"
        f"On instance:\n    {instance!r}"
    )


def _pydantic_error() -> Exception:
    from pydantic import BaseModel, ValidationError

    class _M(BaseModel):
        n: int

    try:
        _M.model_validate({"n": SECRET})
    except ValidationError as exc:
        return exc
    raise AssertionError("unreachable")


async def _via_broker(mod: McpProxyModule, client: AsyncMock, tool: str = "leaky") -> Any:
    app = FastMCP("broker")
    app.tool(audited(f"up_{tool}")(_method(mod, tool)), name=tool)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        async with FastMCPClient(app) as outer:
            return await outer.call_tool(tool, {}, raise_on_error=False)


@pytest.mark.parametrize("make_exc", [_invalid_structured_content, _pydantic_error])
@pytest.mark.parametrize("transport", ["http", "stdio"])
async def test_client_exception_text_goes_through_the_response_filter(
    make_exc: Any, transport: str
) -> None:
    client = _client([_tool("leaky")], call_tool=AsyncMock(side_effect=make_exc()))
    config = {"url": "http://u.test/mcp"} if transport == "http" else _STDIO
    mod = await asyncio.to_thread(_module, config, [_tool("leaky")], client)
    if transport == "stdio":
        with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
            await mod.startup()
    configure_audit(response_filter=ResponseFilter([_REDACT], agent_id="test-agent"))
    try:
        result = await _via_broker(mod, client)
    finally:
        configure_audit(response_filter=None)
    assert result.is_error
    assert SECRET not in result.content[0].text
    assert "[REDACTED]" in result.content[0].text


async def test_client_exception_is_wrapped_as_upstream_error() -> None:
    failing = AsyncMock(side_effect=_invalid_structured_content())
    client = _client([_tool("leaky")], call_tool=failing)
    mod = await asyncio.to_thread(_module, {"url": "http://u.test/mcp"}, [_tool("leaky")], client)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        with pytest.raises(UpstreamToolError) as err:
            await _method(mod, "leaky")()
    assert "Invalid structured content" in err.value.upstream_text


async def test_unprintable_client_exception_becomes_its_class_name() -> None:
    class _Unprintable(Exception):
        def __str__(self) -> str:
            raise ValueError("no")

    client = _client([_tool("leaky")], call_tool=AsyncMock(side_effect=_Unprintable()))
    mod = await asyncio.to_thread(_module, {"url": "http://u.test/mcp"}, [_tool("leaky")], client)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        with pytest.raises(UpstreamToolError) as err:
            await _method(mod, "leaky")()
    assert err.value.upstream_text == "upstream call failed: _Unprintable"


async def test_httpx_errors_keep_their_url_free_route() -> None:
    import httpx

    req = httpx.Request("POST", f"http://user:{SECRET}@u.test/mcp")
    exc = httpx.ConnectError("connection refused", request=req)
    client = _client([_tool("leaky")], call_tool=AsyncMock(side_effect=exc))
    mod = await asyncio.to_thread(_module, {"url": "http://u.test/mcp"}, [_tool("leaky")], client)
    result = await _via_broker(mod, client)
    assert result.is_error
    assert "u.test" not in result.content[0].text
    assert SECRET not in result.content[0].text


async def test_httpx_status_error_keeps_the_url_free_route() -> None:
    """A ConnectError is reconnectable, so it never needed the httpx clause: dropping
    `_is_httpx_error` from the re-raise survived. An HTTPStatusError is not reconnectable,
    and its text quotes the request URL, query string and all."""
    import httpx

    req = httpx.Request("POST", f"http://u.test/mcp?key={SECRET}")
    resp = httpx.Response(401, request=req)
    exc = httpx.HTTPStatusError(
        f"Client error '401 Unauthorized' for url '{req.url}'", request=req, response=resp
    )
    assert SECRET in str(exc), "the error text carries no secret: the test proves nothing"
    client = _client([_tool("leaky")], call_tool=AsyncMock(side_effect=exc))
    mod = await asyncio.to_thread(_module, {"url": "http://u.test/mcp"}, [_tool("leaky")], client)
    result = await _via_broker(mod, client)
    assert result.is_error
    assert "u.test" not in result.content[0].text
    assert SECRET not in result.content[0].text


def test_upstream_text_helper_is_used_for_is_error_results() -> None:
    """Regression guard: the isError route is unchanged by the D10 wrapper."""
    err = _Result(data=None, content=[TextContent(type="text", text="boom")], is_error=True)
    client = _client([_tool("t")], call_tool=AsyncMock(return_value=err))
    mod = _module({"url": "http://u.test/mcp"}, [_tool("t")], client)
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=client):
        with pytest.raises(UpstreamToolError) as e:
            asyncio.run(_method(mod, "t")())
    assert e.value.upstream_text == "boom"


# ── Round 1 audit: calls in flight on a retired client, config edges, dialects ─

_INFLIGHT_SERVER = """
import asyncio, sys
from fastmcp import FastMCP

mcp = FastMCP("inflight")
MARKS = sys.argv[1]


@mcp.tool()
async def hang() -> str:
    await asyncio.sleep(3600)
    return "never"


@mcp.tool()
async def mark() -> str:
    with open(MARKS, "a") as f:
        f.write("ran\\n")
    await asyncio.sleep(5)
    return "marked"


mcp.run()
"""


async def test_call_in_flight_when_another_times_out_is_reported_as_unknown_outcome(
    tmp_path: Any,
) -> None:
    """A real stdio upstream: the second call reached it, so it is not an upstream error."""
    server = tmp_path / "inflight_server.py"
    server.write_text(_INFLIGHT_SERVER)
    marks = tmp_path / "marks.txt"
    config = {"command": sys.executable, "args": [str(server), str(marks)], "call_timeout": 2}
    mod = await asyncio.to_thread(McpProxyModule, _ctx(), {}, config)
    await mod.startup()
    try:
        hang = asyncio.create_task(_method(mod, "hang")())
        await asyncio.sleep(1.0)
        mark = asyncio.create_task(_method(mod, "mark")())
        hung, marked = await asyncio.wait_for(
            asyncio.gather(hang, mark, return_exceptions=True), 15
        )
        assert isinstance(hung, UpstreamTimeout), hung
        assert isinstance(marked, UpstreamUnavailable), marked
        assert not isinstance(marked, UpstreamToolError)
        assert "may have run upstream" in str(marked)
        await asyncio.sleep(0.5)
        assert marks.read_text() == "ran\n"  # delivered once, never retried
    finally:
        await mod.shutdown()


async def test_dead_pipe_on_a_retired_client_is_not_retried() -> None:
    """The reconnectable form of the same failure must not replay the call either."""
    gate = asyncio.Event()

    async def _call(name: str, **_k: Any) -> Any:
        if name == "hang":
            await asyncio.sleep(3600)
        await gate.wait()  # released when the old client is torn down
        raise anyio.ClosedResourceError

    old = _client([_tool("hang"), _tool("write")], call_tool=AsyncMock(side_effect=_call))

    async def _exit(*_a: Any) -> None:
        gate.set()

    old.__aexit__ = AsyncMock(side_effect=_exit)
    mod = await asyncio.to_thread(
        _module, {**_STDIO, "call_timeout": 0.3}, [_tool("hang"), _tool("write")]
    )
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=old):
        await mod.startup()
    fresh = _client([_tool("write")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=fresh):
        hang = asyncio.create_task(_method(mod, "hang")())
        await asyncio.sleep(0.1)
        write = asyncio.create_task(_method(mod, "write")())
        hung, wrote = await asyncio.wait_for(
            asyncio.gather(hang, write, return_exceptions=True), _GUARD_SECONDS
        )
    assert isinstance(hung, UpstreamTimeout), hung
    assert isinstance(wrote, UpstreamUnavailable), wrote
    assert "may have run upstream" in str(wrote)
    assert fresh.call_tool.call_count == 0


async def test_mcp_error_on_a_retired_client_is_reported_as_unknown_outcome() -> None:
    """A client that surfaces the session close as McpError takes the same route."""
    from mcp.shared.exceptions import McpError
    from mcp.types import ErrorData

    gate = asyncio.Event()

    async def _call(name: str, **_k: Any) -> Any:
        if name == "hang":
            await asyncio.sleep(3600)
        await gate.wait()  # released when the old client is torn down
        raise McpError(ErrorData(code=-32000, message="Connection closed"))

    old = _client([_tool("hang"), _tool("write")], call_tool=AsyncMock(side_effect=_call))

    async def _exit(*_a: Any) -> None:
        gate.set()

    old.__aexit__ = AsyncMock(side_effect=_exit)
    mod = await asyncio.to_thread(
        _module, {**_STDIO, "call_timeout": 0.3}, [_tool("hang"), _tool("write")]
    )
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=old):
        await mod.startup()
    hang = asyncio.create_task(_method(mod, "hang")())
    await asyncio.sleep(0.1)
    write = asyncio.create_task(_method(mod, "write")())
    hung, wrote = await asyncio.wait_for(
        asyncio.gather(hang, write, return_exceptions=True), _GUARD_SECONDS
    )
    assert isinstance(hung, UpstreamTimeout), hung
    assert isinstance(wrote, UpstreamUnavailable), wrote
    assert "may have run upstream" in str(wrote)


async def test_a_dead_pipe_that_was_not_retired_still_reconnects_and_retries() -> None:
    mod = await asyncio.to_thread(_module, _STDIO, [_tool("log_event")])
    dead = _client([_tool("log_event")], call_tool=AsyncMock(side_effect=anyio.EndOfStream))
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=dead):
        await mod.startup()
    fresh = _client([_tool("log_event")])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=fresh):
        assert await _method(mod, "log_event")() == {"ok": True}
    assert fresh.call_tool.call_count == 1


@pytest.mark.parametrize("key", ["tool_denylist", "tool_allowlist", "args"])
def test_a_list_key_present_with_no_value_is_refused(key: str) -> None:
    problems = validate_proxy_config({"command": "/bin/upstream", key: None})
    assert problems == [f"{key} must be a list of strings"]


def test_scoped_mcp_validate_refuses_an_empty_denylist_key(tmp_path: Any) -> None:
    import argparse

    from scoped_mcp.server import _run_validate

    path = tmp_path / "m.yml"
    path.write_text(
        "agent_type: test\n"
        "modules:\n"
        "  proxy:\n"
        "    type: mcp_proxy\n"
        "    config:\n"
        "      url: http://u.test/mcp\n"
        "      tool_denylist:\n"
    )
    with pytest.raises(SystemExit) as code:
        _run_validate(argparse.Namespace(manifest=str(path)))
    assert code.value.code == 1


def _dynamic_ref_schema(dialect: str | None, base: str) -> dict:
    schema: dict = {"type": "object", "properties": {"a": {"$dynamicRef": f"{base}/a"}}}
    if dialect:
        schema["$schema"] = dialect
    return schema


@pytest.mark.parametrize(
    ("dialect", "refused"),
    [
        ("http://json-schema.org/draft-07/schema#", False),
        ("https://json-schema.org/draft/2019-09/schema", False),
        ("https://json-schema.org/draft/2020-12/schema", True),
        (None, True),  # no $schema: 2020-12, as the validator assumes
    ],
)
def test_dynamic_ref_counts_only_where_the_dialect_defines_it(
    dialect: str | None, refused: bool
) -> None:
    with _hit_recorder() as (base, hits):
        tool = _tool("t", _dynamic_ref_schema(dialect, base))
        mod = _module({"url": "http://u.test/mcp"}, [tool])
        assert ([m.__name__ for m in mod.get_tool_methods(mode=None)] == []) is refused
        if not refused:
            _method(mod, "t")  # registered, and validation never fetches the ignored key
    assert hits == []


def test_a_subschema_dialect_switch_is_followed() -> None:
    with _hit_recorder() as (base, hits):
        schema = {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "definitions": {
                "inner": {
                    "$id": "https://inner.test/s",
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "properties": {"a": {"$dynamicRef": f"{base}/a"}},
                }
            },
        }
        mod = _module({"url": "http://u.test/mcp"}, [_tool("t", schema)])
        assert mod.get_tool_methods(mode=None) == []
    assert hits == []


# ── header names and values are checked before httpx/h11 sees them ────────────
# Only the mapping shape was checked. A non-str value, a name with a space or colon, or a
# value with CR/LF (a ${VAR} secret read from a file with its newline) passed validate and
# init, then failed in h11 at discovery, whose error quotes the value into the
# module_init_failed ops line. Every message here names the header, never its value.

_HDR_SENTINEL = "hdr-sentinel-" + "5f0e3a9c71b2"


@pytest.mark.parametrize(
    ("headers", "named"),
    [
        ({"X-Count": 5}, "headers.X-Count"),
        ({5: "v"}, "headers entry 1"),
        ({"Bad Name": "v"}, "headers entry 1"),
        ({"a:b": "v"}, "headers entry 1"),
        ({"": "v"}, "headers entry 1"),
        ({"Authorization": f"Bearer {_HDR_SENTINEL}\n"}, "headers.Authorization"),
        ({"Authorization": f"Bearer {_HDR_SENTINEL}\r\nX-Injected: 1"}, "headers.Authorization"),
        ({"Authorization": f"Bearer {_HDR_SENTINEL}\x00"}, "headers.Authorization"),
        ({"Authorization": f"Bearer {_HDR_SENTINEL} "}, "headers.Authorization"),
        ({"Authorization": f"Bearer {_HDR_SENTINEL}é"}, "headers.Authorization"),
        ({"Accept": "json", "X-Second": f"{_HDR_SENTINEL}\n"}, "headers.X-Second"),
    ],
)
def test_validator_refuses_bad_header_names_and_values(headers: dict, named: str) -> None:
    config = {"url": "http://u.test/mcp", "headers": headers}
    problems = validate_proxy_config(config)
    assert any(p.startswith(named) for p in problems), problems
    assert _HDR_SENTINEL not in "; ".join(problems)
    with pytest.raises(ValueError) as exc:
        _module(config, [])
    assert named in str(exc.value)
    assert _HDR_SENTINEL not in str(exc.value)


@pytest.mark.parametrize(
    "headers",
    [
        {"Authorization": f"Bearer {_HDR_SENTINEL}"},
        {"X-User-ID": "research", "CONTEXT7_API_KEY": _HDR_SENTINEL},
        {"X-Empty": ""},
        {"X-Spaced": "a b\tc"},
    ],
)
def test_validator_accepts_well_formed_headers(headers: dict) -> None:
    assert validate_proxy_config({"url": "http://u.test/mcp", "headers": headers}) == []


@pytest.mark.parametrize(
    ("env_value", "header_line"),
    [
        # A file-sourced secret keeps its newline; YAML folds it to a trailing space.
        (_HDR_SENTINEL + "\n", '        Authorization: "Bearer ${P5_UPSTREAM_TOKEN}"\n'),
        # A YAML escape puts a real CR LF in the middle of the value.
        (_HDR_SENTINEL, '        X-Mid: "${P5_UPSTREAM_TOKEN}\\r\\nX-Injected: 1"\n'),
    ],
)
def test_scoped_mcp_validate_refuses_a_header_value_h11_would_refuse(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    env_value: str,
    header_line: str,
) -> None:
    """load_manifest reports only the error class (its messages can hold expanded
    secrets), so the refusal is checked by exit code against the clean manifest below."""
    import argparse

    from scoped_mcp.server import _run_validate

    monkeypatch.setenv("P5_UPSTREAM_TOKEN", env_value)
    path = tmp_path / "m.yml"
    path.write_text(
        "agent_type: test\n"
        "modules:\n"
        "  proxy:\n"
        "    type: mcp_proxy\n"
        "    config:\n"
        "      url: http://u.test/mcp\n"
        "      headers:\n" + header_line
    )
    with pytest.raises(SystemExit) as code:
        _run_validate(argparse.Namespace(manifest=str(path)))
    assert code.value.code == 1
    out = capsys.readouterr()
    assert "INVALID" in out.err
    assert _HDR_SENTINEL not in out.err + out.out


def test_scoped_mcp_validate_accepts_a_clean_header_secret(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import argparse

    from scoped_mcp.server import _run_validate

    monkeypatch.setenv("P5_UPSTREAM_TOKEN", _HDR_SENTINEL)
    path = tmp_path / "m.yml"
    path.write_text(
        "agent_type: test\n"
        "modules:\n"
        "  proxy:\n"
        "    type: mcp_proxy\n"
        "    config:\n"
        "      url: http://u.test/mcp\n"
        "      headers:\n"
        '        Authorization: "Bearer ${P5_UPSTREAM_TOKEN}"\n'
    )
    _run_validate(argparse.Namespace(manifest=str(path)))
    assert "OK: manifest valid" in capsys.readouterr().err

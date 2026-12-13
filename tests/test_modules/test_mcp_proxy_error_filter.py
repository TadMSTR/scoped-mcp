"""Upstream error results go through the response filter (code review 39cb4061821cc549).

fastmcp's client raises ``ToolError(result.content[0].text)`` for an ``isError`` result when
``raise_on_error`` is left at its default. That exception left ``proxy_call`` before
``@audited`` reached the response filter, so an upstream error carrying a credential (or an
injected instruction) reached the agent word for word, whatever ``response_filters`` said.

Every test here drives the error through the chain production runs: upstream FastMCP ->
mcp_proxy -> ``@audited`` -> broker FastMCP -> agent. The e2e filter tests set
``raise_on_error=False`` only on the outer client, so they never covered this path.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
import structlog
from fastmcp import Client as FastMCPClient
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from scoped_mcp.audit import audited, configure_audit
from scoped_mcp.contrib.response_filter import ResponseFilter
from scoped_mcp.exceptions import UpstreamToolError
from scoped_mcp.identity import AgentContext
from scoped_mcp.modules.mcp_proxy import McpProxyModule

SECRET = "sk-" + "x" * 24
UPSTREAM_TEXT = f"401 Unauthorized for https://api.example/v1?key={SECRET}"

_REDACT = {
    "name": "response-credential-leak",
    "pattern": "(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|AKIA[A-Z0-9]{16})",
    "action": "redact",
}
_BLOCK = {**_REDACT, "name": "response-credential-block", "action": "block"}
_WARN = {"name": "response-injection-attempt", "pattern": "Unauthorized", "action": "warn"}


def _upstream() -> FastMCP:
    up = FastMCP("upstream")

    @up.tool
    def fails() -> str:
        raise ToolError(UPSTREAM_TEXT)

    return up


def _module() -> McpProxyModule:
    return McpProxyModule(
        agent_ctx=AgentContext(agent_id="test-agent", agent_type="test"),
        credentials={},
        config={"url": "http://127.0.0.1:8485/mcp"},
    )


async def _via_broker(mod: McpProxyModule, tool: str = "fails") -> Any:
    method = next(m for m in mod.get_tool_methods(mode=None) if m.__name__ == tool)
    app = FastMCP("broker")
    app.tool(audited(f"upstream_{tool}")(method), name=tool)
    async with FastMCPClient(app) as client:
        return await client.call_tool(tool, {}, raise_on_error=False)


def _run(transport: str, rules: list[dict] | None) -> Any:
    """Call the upstream's failing tool through the proxy on the given transport path."""
    up = _upstream()
    configure_audit(response_filter=ResponseFilter(rules, agent_id="test-agent") if rules else None)
    try:
        with patch("scoped_mcp.modules.mcp_proxy.Client", lambda *_a, **_k: FastMCPClient(up)):
            mod = _module()

            async def run() -> Any:
                if transport == "http":
                    return await _via_broker(mod)
                if transport == "stdio":
                    async with FastMCPClient(up) as persistent:
                        mod._persistent_client = persistent
                        return await _via_broker(mod)
                # "reconnect": the persistent pipe is dead; the retry goes to a fresh client.
                async with FastMCPClient(up) as fresh:

                    class _Dead:
                        async def call_tool(self, *_a: Any, **_k: Any) -> Any:
                            raise BrokenPipeError

                    async def _reconnect(_failed_generation: int) -> Any:
                        mod._persistent_client = fresh
                        return fresh

                    mod._persistent_client = _Dead()
                    with patch.object(mod, "_reconnect_persistent", _reconnect):
                        return await _via_broker(mod)

            return asyncio.run(run())
    finally:
        configure_audit(response_filter=None)


_TRANSPORTS = ["http", "stdio", "reconnect"]


@pytest.mark.parametrize("transport", _TRANSPORTS)
def test_redact_rule_redacts_upstream_error_text(transport: str) -> None:
    result = _run(transport, [_REDACT])
    assert result.is_error
    text = result.content[0].text
    assert SECRET not in text
    # The agent still gets the upstream's message, with only the credential replaced.
    assert text == UPSTREAM_TEXT.replace(SECRET, "[REDACTED]")


@pytest.mark.parametrize("transport", _TRANSPORTS)
def test_block_rule_replaces_upstream_error_text(transport: str) -> None:
    result = _run(transport, [_BLOCK])
    assert result.is_error
    text = result.content[0].text
    assert "blocked by response filter policy" in text
    assert "401" not in text
    assert SECRET not in text


@pytest.mark.parametrize("transport", _TRANSPORTS)
def test_filter_off_forwards_upstream_error_unchanged(transport: str) -> None:
    """Control: with no filter the upstream text arrives verbatim, so the tests above can fail,
    and an unfiltered broker behaves as before (the agent sees the upstream's message)."""
    result = _run(transport, None)
    assert result.is_error
    assert result.content[0].text == UPSTREAM_TEXT


def test_warn_rule_logs_and_forwards_upstream_error() -> None:
    with structlog.testing.capture_logs() as logs:
        result = _run("http", [_WARN])
    assert result.is_error
    assert result.content[0].text == UPSTREAM_TEXT
    assert any(r.get("filter_name") == "response-injection-attempt" for r in logs)


def test_audit_records_class_name_only() -> None:
    """The call is still a tool_error, logged by class name; the upstream text is not logged."""
    with structlog.testing.capture_logs() as logs:
        _run("http", [_REDACT])
    errors = [r for r in logs if r.get("event") == "tool_error"]
    assert [r["error"] for r in errors] == ["UpstreamToolError"]
    assert SECRET not in repr(logs)
    assert "401 Unauthorized" not in repr(logs)


def test_upstream_error_without_text_gets_fastmcp_default_message() -> None:
    class _NoText:
        async def call_tool(self, *_a: Any, **_k: Any) -> Any:
            return SimpleNamespace(is_error=True, content=[], data=None)

    up = _upstream()  # discovery only: the call itself goes to _NoText
    with patch("scoped_mcp.modules.mcp_proxy.Client", lambda *_a, **_k: FastMCPClient(up)):
        mod = _module()
    mod._persistent_client = _NoText()
    configure_audit(response_filter=ResponseFilter([_REDACT], agent_id="test-agent"))
    try:
        result = asyncio.run(_via_broker(mod))
    finally:
        configure_audit(response_filter=None)
    assert result.is_error
    assert result.content[0].text == "Tool 'fails' returned an error"


def test_upstream_tool_error_str_does_not_carry_the_upstream_text() -> None:
    """Fail closed: if anything ever let this exception skip @audited, FastMCP would send
    str(exc). That must not be the upstream text."""
    exc = UpstreamToolError(UPSTREAM_TEXT)
    assert exc.upstream_text == UPSTREAM_TEXT
    assert SECRET not in str(exc)
    assert "401" not in str(exc)


def test_upstream_error_url_userinfo_is_redacted() -> None:
    """The upstream's text is not ours to know: a userinfo credential no filter rule matches
    is still removed before it reaches the agent."""
    password = "w" * 20
    text_with_userinfo = f"connect failed: postgres://app:{password}@db.example.test/main"

    class _Upstream:
        async def call_tool(self, *_a: Any, **_k: Any) -> Any:
            from mcp.types import TextContent

            return SimpleNamespace(
                is_error=True,
                content=[TextContent(type="text", text=text_with_userinfo)],
                data=None,
            )

    up = _upstream()  # discovery only
    with patch("scoped_mcp.modules.mcp_proxy.Client", lambda *_a, **_k: FastMCPClient(up)):
        mod = _module()
    mod._persistent_client = _Upstream()
    result = asyncio.run(_via_broker(mod))
    assert result.is_error
    assert password not in result.content[0].text
    assert "postgres://***@db.example.test/main" in result.content[0].text


# --- JSON-RPC error responses -------------------------------------------------------------
#
# The second form of upstream error text. A JSON-RPC error response to tools/call (invalid
# params, unknown tool, or a server on another SDK raising a protocol error) is raised by the
# MCP client session as McpError, not returned as an isError result. An in-process FastMCP
# upstream converts its own McpError into an isError result, so these tests stand in for the
# session at the client boundary, which is where a real upstream's error response surfaces.


def _jsonrpc_error() -> Exception:
    from mcp.shared.exceptions import McpError
    from mcp.types import ErrorData

    return McpError(ErrorData(code=-32602, message=UPSTREAM_TEXT))


class _RaisesJsonRpcError:
    async def call_tool(self, *_a: Any, **_k: Any) -> Any:
        raise _jsonrpc_error()

    async def __aenter__(self) -> _RaisesJsonRpcError:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        return None


def _run_jsonrpc(transport: str, rules: list[dict] | None) -> Any:
    up = _upstream()  # discovery only: every call goes to _RaisesJsonRpcError
    with patch("scoped_mcp.modules.mcp_proxy.Client", lambda *_a, **_k: FastMCPClient(up)):
        mod = _module()
    configure_audit(response_filter=ResponseFilter(rules, agent_id="test-agent") if rules else None)
    try:
        if transport == "http":
            with patch(
                "scoped_mcp.modules.mcp_proxy.Client", lambda *_a, **_k: _RaisesJsonRpcError()
            ):
                return asyncio.run(_via_broker(mod))
        if transport == "stdio":
            mod._persistent_client = _RaisesJsonRpcError()
            return asyncio.run(_via_broker(mod))

        class _Dead:
            async def call_tool(self, *_a: Any, **_k: Any) -> Any:
                raise BrokenPipeError

        async def _reconnect(_failed_generation: int) -> Any:
            mod._persistent_client = _RaisesJsonRpcError()
            return mod._persistent_client

        mod._persistent_client = _Dead()
        with patch.object(mod, "_reconnect_persistent", _reconnect):
            return asyncio.run(_via_broker(mod))
    finally:
        configure_audit(response_filter=None)


def test_jsonrpc_error_surfaces_as_mcp_error_from_the_client_session() -> None:
    """The premise: a genuine JSON-RPC error response reaches the client as McpError."""
    import anyio
    from mcp.server.lowlevel import Server
    from mcp.shared.exceptions import McpError
    from mcp.shared.memory import create_connected_server_and_client_session
    from mcp.types import CallToolRequest

    low = Server("low")

    async def _handler(_req: Any) -> Any:
        raise _jsonrpc_error()

    low.request_handlers[CallToolRequest] = _handler

    async def run() -> None:
        async with create_connected_server_and_client_session(low) as session:
            await session.call_tool("fails", {})

    def _leaves(exc: BaseException) -> list[BaseException]:
        if isinstance(exc, BaseExceptionGroup):
            return [leaf for e in exc.exceptions for leaf in _leaves(e)]
        return [exc]

    with pytest.raises(BaseException) as caught:  # the session's task group may wrap it
        anyio.run(run)
    errors = [e for e in _leaves(caught.value) if isinstance(e, McpError)]
    assert errors and "401 Unauthorized" in str(errors[0])


@pytest.mark.parametrize("transport", _TRANSPORTS)
def test_redact_rule_redacts_jsonrpc_error_text(transport: str) -> None:
    result = _run_jsonrpc(transport, [_REDACT])
    assert result.is_error
    text = result.content[0].text
    assert SECRET not in text
    assert text == UPSTREAM_TEXT.replace(SECRET, "[REDACTED]")


@pytest.mark.parametrize("transport", _TRANSPORTS)
def test_block_rule_replaces_jsonrpc_error_text(transport: str) -> None:
    result = _run_jsonrpc(transport, [_BLOCK])
    assert result.is_error
    text = result.content[0].text
    assert "blocked by response filter policy" in text
    assert SECRET not in text


@pytest.mark.parametrize("transport", _TRANSPORTS)
def test_filter_off_forwards_jsonrpc_error_unchanged(transport: str) -> None:
    """Control: with no filter the agent still gets the upstream's message, so the tests
    above can fail."""
    result = _run_jsonrpc(transport, None)
    assert result.is_error
    assert UPSTREAM_TEXT in result.content[0].text

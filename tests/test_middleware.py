"""Tests for ToolCallMiddleware protocol and MiddlewareChain composition."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from scoped_mcp.identity import AgentContext
from scoped_mcp.middleware import MiddlewareChain, ToolCallMiddleware


@pytest.fixture
def agent_ctx():
    return AgentContext(agent_id="test-agent", agent_type="test")


@pytest.mark.asyncio
async def test_middleware_chain_empty_calls_handler_directly(agent_ctx):
    """Empty middleware list passes through to the handler unchanged."""
    chain = MiddlewareChain([])
    handler = AsyncMock(return_value="direct_result")
    wrapped = chain.wrap("test_tool", handler, agent_ctx)

    result = await wrapped(foo="bar")

    handler.assert_awaited_once_with(foo="bar")
    assert result == "direct_result"


@pytest.mark.asyncio
async def test_middleware_chain_calls_middleware_in_order(agent_ctx):
    """Middleware is called in list order (first in, first wrapped)."""
    call_order = []

    class RecordingMiddleware:
        def __init__(self, name):
            self.name = name

        async def __call__(self, agent_ctx, tool_name, kwargs, call_next):
            call_order.append(f"before:{self.name}")
            result = await call_next()
            call_order.append(f"after:{self.name}")
            return result

    chain = MiddlewareChain([RecordingMiddleware("a"), RecordingMiddleware("b")])
    handler = AsyncMock(return_value="result")
    wrapped = chain.wrap("test_tool", handler, agent_ctx)

    result = await wrapped()

    assert result == "result"
    assert call_order == ["before:a", "before:b", "after:b", "after:a"]


@pytest.mark.asyncio
async def test_middleware_chain_propagates_exception(agent_ctx):
    """Exceptions from the handler propagate through the middleware chain."""

    class PassthroughMiddleware:
        async def __call__(self, agent_ctx, tool_name, kwargs, call_next):
            return await call_next()

    chain = MiddlewareChain([PassthroughMiddleware()])
    handler = AsyncMock(side_effect=ValueError("upstream error"))
    wrapped = chain.wrap("test_tool", handler, agent_ctx)

    with pytest.raises(ValueError, match="upstream error"):
        await wrapped()


@pytest.mark.asyncio
async def test_middleware_receives_correct_tool_name_and_kwargs(agent_ctx):
    """Middleware sees the namespaced tool name and the actual kwargs."""
    received = {}

    class InspectingMiddleware:
        async def __call__(self, agent_ctx, tool_name, kwargs, call_next):
            received["tool_name"] = tool_name
            received["kwargs"] = dict(kwargs)
            return await call_next()

    chain = MiddlewareChain([InspectingMiddleware()])
    handler = AsyncMock(return_value=None)
    wrapped = chain.wrap("matrix_send_message", handler, agent_ctx)
    await wrapped(room_id="!abc:test", content="hello")

    assert received["tool_name"] == "matrix_send_message"
    assert received["kwargs"] == {"room_id": "!abc:test", "content": "hello"}


def test_middleware_protocol_is_runtime_checkable(agent_ctx):
    """ToolCallMiddleware is @runtime_checkable — isinstance() works on callables."""

    class ValidMiddleware:
        async def __call__(self, agent_ctx, tool_name, kwargs, call_next):
            return await call_next()

    assert isinstance(ValidMiddleware(), ToolCallMiddleware)


@pytest.mark.asyncio
async def test_wrapped_callable_preserves_handler_name(agent_ctx):
    """chain.wrap() preserves the handler's __name__ on the returned callable."""

    async def my_tool_handler(**kwargs):
        return "result"

    chain = MiddlewareChain([])
    wrapped = chain.wrap("ns_my_tool_handler", my_tool_handler, agent_ctx)
    assert wrapped.__name__ == "my_tool_handler"


@pytest.mark.asyncio
async def test_wrap_propagates_handler_signature(agent_ctx):
    """P5: chain.wrap() copies __signature__ so fastmcp 3.x can register the tool."""

    async def typed_handler(message: str, count: int = 1) -> str:
        return message * count

    chain = MiddlewareChain([])
    wrapped = chain.wrap("test_tool", typed_handler, agent_ctx)

    assert hasattr(wrapped, "__signature__")
    sig = wrapped.__signature__
    assert "message" in sig.parameters
    assert "count" in sig.parameters
    assert sig.parameters["count"].default == 1


# ── parameter types survive the wrapper ──────────────────────────────────────
# Typing every wrapper parameter Any survived the suite: the signature test reads only
# names and defaults. FastMCP takes argument types from __annotations__, so every module
# tool would accept any JSON type, and a list `body` would skip the argument filter.


async def test_wrap_keeps_parameter_types_for_validation(agent_ctx):
    from fastmcp import Client, FastMCP
    from fastmcp.exceptions import ToolError

    from scoped_mcp.contrib.arg_filter import ArgumentFilterMiddleware

    ran: list[tuple] = []

    async def write_note(body: str, count: int = 1) -> str:
        ran.append((body, count))
        return "written"

    block = ArgumentFilterMiddleware(
        rules=[{"name": "no-drop", "pattern": "DROP", "fields": ["body"], "action": "block"}],
        agent_id=agent_ctx.agent_id,
    )
    wrapped = MiddlewareChain([block]).wrap("write_note", write_note, agent_ctx)

    hints = wrapped.__annotations__
    assert hints["body"] in (str, "str")
    assert hints["count"] in (int, "int")

    server = FastMCP("types-test")
    server.tool(wrapped)
    tools = {t.name: t for t in await server.list_tools()}
    props = tools["write_note"].parameters["properties"]
    assert props["body"]["type"] == "string"
    assert props["count"]["type"] == "integer"

    async with Client(server) as client:
        ok = await client.call_tool("write_note", {"body": "ok", "count": 2})
        assert ok.content[0].text == "written"
        with pytest.raises(ToolError):
            await client.call_tool("write_note", {"body": ["DROP everything"]})
        with pytest.raises(ToolError):
            await client.call_tool("write_note", {"body": "ok", "count": "abc"})
    assert ran == [("ok", 2)], "a mistyped argument reached the handler"

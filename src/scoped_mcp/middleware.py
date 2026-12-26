"""Tool call middleware protocol and chain composition for scoped-mcp.

Middleware intercepts every tool invocation at the registry level, after
scoping is applied and before the actual tool function executes.

Usage:
    from scoped_mcp.middleware import MiddlewareChain
    from scoped_mcp.contrib.otel import OtelMiddleware

    server = build_server(
        agent_ctx, manifest,
        middleware=[OtelMiddleware()],
    )

Protocol:
    Each middleware is an async callable:
        async def __call__(agent_ctx, tool_name, kwargs, call_next) -> Any

    It must call ``await call_next()`` exactly once to continue the chain.
    Omitting the call silently short-circuits the chain — subsequent middleware
    and the tool handler will not run.
    The return value of ``call_next()`` is the tool's result.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

import structlog

_log = structlog.get_logger("ops")


@runtime_checkable
class ToolCallMiddleware(Protocol):
    """Intercept a tool call. Call ``await call_next()`` to continue the chain."""

    async def __call__(
        self,
        agent_ctx: Any,
        tool_name: str,
        kwargs: dict[str, Any],
        call_next: Callable[[], Any],
    ) -> Any: ...


class MiddlewareChain:
    """Composes a list of ToolCallMiddleware into a single callable chain."""

    def __init__(self, middleware: list[ToolCallMiddleware]) -> None:
        self._middleware = middleware

    def wrap(self, tool_name: str, handler: Callable, agent_ctx: Any) -> Callable:
        """Return a new async callable that runs handler through all middleware."""

        async def call_with_middleware(**kwargs: Any) -> Any:
            # List order: index 0 is the outermost wrapper (first in, first wrapped).
            # Do NOT reverse — reversed() here would invert the documented execution order.
            chain = self._middleware

            async def _run(idx: int) -> Any:
                if idx >= len(chain):
                    return await handler(**kwargs)
                mw = chain[idx]
                # Pass a copy so middleware mutations don't propagate through the chain.
                # The handler always uses the original kwargs from the outer closure.
                return await mw(
                    agent_ctx=agent_ctx,
                    tool_name=tool_name,
                    kwargs=dict(kwargs),
                    call_next=lambda: _run(idx + 1),
                )

            return await _run(0)

        call_with_middleware.__name__ = handler.__name__
        # FastMCP builds the tool description and per-parameter docs from inspect.getdoc(),
        # which does not follow __wrapped__: without these every wrapped tool is served with
        # no description. Explicit copies, not functools.update_wrapper, which would also
        # replace __annotations__ and __dict__ and change the signature FastMCP reads.
        call_with_middleware.__doc__ = handler.__doc__
        call_with_middleware.__qualname__ = getattr(handler, "__qualname__", handler.__name__)
        call_with_middleware.__module__ = getattr(handler, "__module__", __name__)
        try:
            sig = inspect.signature(handler)
            call_with_middleware.__signature__ = sig
            call_with_middleware.__annotations__ = {
                p.name: (p.annotation if p.annotation is not inspect.Parameter.empty else Any)
                for p in sig.parameters.values()
            }
            call_with_middleware.__annotations__["return"] = Any
            call_with_middleware.__wrapped__ = handler
        except (ValueError, TypeError) as sig_err:
            _log.warning(
                "middleware_sig_propagation_failed",
                handler=getattr(handler, "__name__", "?"),
                error=str(sig_err),
            )
        return call_with_middleware

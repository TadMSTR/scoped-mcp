"""Tests for modules/matrix.py — allowlist enforcement, successful send."""

from __future__ import annotations

import json
import re

import pytest

respx = pytest.importorskip("respx")
from httpx import Response

from scoped_mcp.exceptions import ScopeViolation
from scoped_mcp.identity import AgentContext
from scoped_mcp.modules.matrix import MatrixModule


@pytest.fixture
def matrix_module(agent_ctx: AgentContext) -> MatrixModule:
    return MatrixModule(
        agent_ctx=agent_ctx,
        credentials={
            "MATRIX_HOMESERVER": "http://matrix.test",
            "MATRIX_ACCESS_TOKEN": "EXAMPLE_TOKEN",
        },
        config={"allowed_rooms": ["!room1:matrix.test"]},
    )


@pytest.mark.asyncio
@respx.mock
async def test_send_success(matrix_module: MatrixModule) -> None:
    route = respx.put(url__regex=r"http://matrix\.test/_matrix/client/v3/rooms/.+/send/.+").mock(
        return_value=Response(200, json={"event_id": "$abc"})
    )
    result = await matrix_module.send(room="!room1:matrix.test", message="hello")
    assert result is True

    assert route.call_count == 1
    request = route.calls.last.request
    assert request.headers["Authorization"] == "Bearer EXAMPLE_TOKEN"
    assert json.loads(request.content) == {"msgtype": "m.text", "body": "hello"}
    # The room id is percent-encoded as ONE path segment; the txn id follows.
    path = request.url.raw_path.decode()
    prefix = "/_matrix/client/v3/rooms/%21room1%3Amatrix.test/send/m.room.message/"
    assert path.startswith(prefix)
    assert re.fullmatch(r"[0-9a-f]{32}", path.removeprefix(prefix))


@pytest.mark.asyncio
@respx.mock
async def test_send_encodes_reserved_characters_in_the_room_id(agent_ctx: AgentContext) -> None:
    """An operator-configured room id with / or ? must not change the endpoint."""
    room = "!a/b?c:matrix.test"
    module = MatrixModule(
        agent_ctx=agent_ctx,
        credentials={
            "MATRIX_HOMESERVER": "http://matrix.test",
            "MATRIX_ACCESS_TOKEN": "EXAMPLE_TOKEN",
        },
        config={"allowed_rooms": [room]},
    )
    route = respx.put(url__regex=r"http://matrix\.test/.*").mock(
        return_value=Response(200, json={"event_id": "$abc"})
    )
    assert await module.send(room=room, message="hi") is True
    request = route.calls.last.request
    assert request.url.query == b""
    assert request.url.raw_path.decode().startswith(
        "/_matrix/client/v3/rooms/%21a%2Fb%3Fc%3Amatrix.test/send/m.room.message/"
    )


@pytest.mark.asyncio
async def test_blocked_room_raises_scope_violation(matrix_module: MatrixModule) -> None:
    with pytest.raises(ScopeViolation):
        await matrix_module.send(room="!evil:attacker.com", message="inject")


def test_no_allowed_rooms_raises(agent_ctx: AgentContext) -> None:
    with pytest.raises(ValueError, match="allowed_rooms"):
        MatrixModule(
            agent_ctx=agent_ctx,
            credentials={
                "MATRIX_HOMESERVER": "http://matrix.test",
                "MATRIX_ACCESS_TOKEN": "EXAMPLE_TOKEN",
            },
            config={},
        )

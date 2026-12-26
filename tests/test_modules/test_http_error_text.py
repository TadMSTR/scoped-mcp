"""Credential URLs never reach the agent in an HTTP error's text.

``raise_for_status()`` raises ``httpx.HTTPStatusError``, whose ``str()`` carries the request
URL: for discord_webhook and slack_webhook that URL is the credential, and for ntfy the
topic in it can be. FastMCP sends a tool exception's text to the client, so the agent got
the webhook URL back from any 4xx/5xx (code review bf70804095cc332e, 0f951c65fce53d5a,
c794aa239eae13c2). ``@audited`` now reduces httpx errors to the method and status, and
runs every tool error's text through the by-value credential redaction the log sinks use.

Each test calls through ``@audited`` and a broker FastMCP, so it asserts what the agent
receives. These are also the modules' first non-2xx tests (73b9cd91947b2a12,
d5739931c9c196ed, ec93109bd360d430): without ``raise_for_status()`` each send would
return True and every case below would fail.
"""

from __future__ import annotations

import asyncio
from typing import Any, ClassVar

import httpx
import pytest
from fastmcp import Client as FastMCPClient
from fastmcp import FastMCP

respx = pytest.importorskip("respx")

from scoped_mcp.audit import audited, configure_value_redaction
from scoped_mcp.identity import AgentContext
from scoped_mcp.modules._base import ToolModule, tool
from scoped_mcp.modules.discord_webhook import DiscordWebhookModule
from scoped_mcp.modules.ntfy import NtfyModule
from scoped_mcp.modules.slack_webhook import SlackWebhookModule

CTX = AgentContext(agent_id="test-agent", agent_type="test")
DISCORD_URL = "https://hooks.test/api/webhooks/1234567890/" + "x" * 32
SLACK_URL = "https://hooks.test/services/T0000/B0000/" + "y" * 24
NTFY_URL = "https://ntfy.test"
NTFY_TOPIC = "private-topic-" + "z" * 16


def _agent_sees(module: ToolModule, name: str, **kwargs: Any) -> Any:
    method = next(m for m in module.get_tool_methods(mode=None) if m.__name__ == name)
    app = FastMCP("broker")
    app.tool(audited(f"{module.name}_{name}")(method), name=name)

    async def run() -> Any:
        async with FastMCPClient(app) as client:
            return await client.call_tool(name, kwargs, raise_on_error=False)

    return asyncio.run(run())


def _discord() -> DiscordWebhookModule:
    return DiscordWebhookModule(CTX, {"DISCORD_WEBHOOK_URL": DISCORD_URL}, {})


def _slack() -> SlackWebhookModule:
    return SlackWebhookModule(CTX, {"SLACK_WEBHOOK_URL": SLACK_URL}, {})


def _ntfy() -> NtfyModule:
    return NtfyModule(CTX, {"NTFY_URL": NTFY_URL}, {"topic": NTFY_TOPIC})


_CASES = [
    pytest.param(
        _discord, DISCORD_URL, {"content": ""}, 400, [DISCORD_URL, "hooks.test"], id="discord-400"
    ),
    pytest.param(_slack, SLACK_URL, {"text": ""}, 400, [SLACK_URL, "hooks.test"], id="slack-400"),
    pytest.param(_slack, SLACK_URL, {"text": "hi"}, 404, [SLACK_URL, "hooks.test"], id="slack-404"),
    # ntfy publishes as JSON to the server root; the topic is in the body, never the URL.
    pytest.param(
        _ntfy,
        f"{NTFY_URL}/",
        {"title": "t", "message": "m"},
        403,
        [NTFY_TOPIC, "ntfy.test"],
        id="ntfy-403",
    ),
    pytest.param(
        _ntfy,
        f"{NTFY_URL}/",
        {"title": "t", "message": "m"},
        502,
        [NTFY_TOPIC, "ntfy.test"],
        id="ntfy-502",
    ),
]


@pytest.mark.parametrize(("make", "url", "kwargs", "status", "secrets"), _CASES)
def test_http_error_carries_status_not_url(make, url, kwargs, status, secrets) -> None:
    with respx.mock:
        respx.post(url).mock(return_value=httpx.Response(status))
        result = _agent_sees(make(), "send", **kwargs)
    assert result.is_error
    text = result.content[0].text
    assert f"HTTP {status}" in text
    assert "POST" in text
    for secret in secrets:
        assert secret not in text


def test_rate_limit_keeps_the_retry_hint() -> None:
    """FastMCP turned a 429 into a "retry later" hint; the guard keeps that meaning."""
    with respx.mock:
        respx.post(DISCORD_URL).mock(return_value=httpx.Response(429))
        result = _agent_sees(_discord(), "send", content="hi")
    text = result.content[0].text
    assert "HTTP 429" in text
    assert "retry" in text
    assert DISCORD_URL not in text


def test_request_error_does_not_carry_the_url() -> None:
    """A transport error's message can name the URL; only its class reaches the agent."""
    with respx.mock:
        respx.post(DISCORD_URL).mock(side_effect=httpx.ConnectError(f"cannot reach {DISCORD_URL}"))
        result = _agent_sees(_discord(), "send", content="hi")
    text = result.content[0].text
    assert "ConnectError" in text
    assert DISCORD_URL not in text
    assert "hooks.test" not in text


def test_timeout_keeps_the_retry_hint() -> None:
    with respx.mock:
        respx.post(DISCORD_URL).mock(side_effect=httpx.ReadTimeout(f"timed out on {DISCORD_URL}"))
        result = _agent_sees(_discord(), "send", content="hi")
    text = result.content[0].text
    assert "ReadTimeout" in text
    assert "retry" in text
    assert DISCORD_URL not in text


class _Leaky(ToolModule):
    """A tool that puts a credential in a non-HTTP error, as a careless module might."""

    name: ClassVar[str] = "leaky"
    required_credentials: ClassVar[list[str]] = ["LEAKY_WEBHOOK_URL"]

    @tool(mode="write")
    async def send(self) -> bool:
        raise ValueError(f"bad config: {self.credentials['LEAKY_WEBHOOK_URL']}")


def test_any_tool_error_is_redacted_by_value() -> None:
    secret = "https://hooks.test/leaky/" + "q" * 24
    configure_value_redaction(environ={"LEAKY_WEBHOOK_URL": secret})
    try:
        result = _agent_sees(_Leaky(CTX, {"LEAKY_WEBHOOK_URL": secret}, {}), "send")
    finally:
        configure_value_redaction(environ={})
    assert result.is_error
    text = result.content[0].text
    assert secret not in text
    assert "bad config: <redacted-value:LEAKY_WEBHOOK_URL>" in text


def test_ordinary_tool_error_is_unchanged() -> None:
    """Control: errors without a known secret keep their text, so agents can still act on
    validation and scope errors (mask_error_details stays off)."""

    class _Plain(ToolModule):
        name: ClassVar[str] = "plain"
        required_credentials: ClassVar[list[str]] = []

        @tool(mode="write")
        async def send(self) -> bool:
            raise ValueError("content must not be empty")

    result = _agent_sees(_Plain(CTX, {}, {}), "send")
    assert result.is_error
    assert "content must not be empty" in result.content[0].text


def test_url_userinfo_in_tool_error_is_redacted_even_when_not_configured() -> None:
    """By-value redaction only knows configured secrets. A credential in URL userinfo that
    scoped-mcp never saw (an upstream's own, say) is caught by the userinfo pass."""
    password = "p" * 20

    class _Userinfo(ToolModule):
        name: ClassVar[str] = "userinfo"
        required_credentials: ClassVar[list[str]] = []

        @tool(mode="write")
        async def send(self) -> bool:
            raise ValueError(f"could not reach https://svc:{password}@db.example.test/x")

    result = _agent_sees(_Userinfo(CTX, {}, {}), "send")
    assert result.is_error
    text = result.content[0].text
    assert password not in text
    assert "https://***@db.example.test/x" in text

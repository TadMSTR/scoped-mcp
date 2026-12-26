"""Tests for notification modules — credential isolation, recipient/room validation.

All HTTP calls use respx (httpx mock backend). No real SMTP/ntfy/Slack/Discord
connections are made during tests. Matrix tests live in test_matrix.py.
"""

from __future__ import annotations

import pytest

respx = pytest.importorskip("respx")
from httpx import Response

from scoped_mcp.identity import AgentContext
from scoped_mcp.modules.discord_webhook import DiscordWebhookModule
from scoped_mcp.modules.ntfy import NtfyModule
from scoped_mcp.modules.slack_webhook import SlackWebhookModule

# ── NtfyModule ────────────────────────────────────────────────────────────────


@pytest.fixture
def ntfy_module(agent_ctx: AgentContext) -> NtfyModule:
    return NtfyModule(
        agent_ctx=agent_ctx,
        credentials={"NTFY_URL": "http://ntfy.test"},
        config={"topic": "test-topic", "max_priority": "high"},
    )


def _sent_json(route) -> dict:
    import json

    return json.loads(route.calls[0].request.content)


@pytest.mark.asyncio
@respx.mock
async def test_ntfy_send_success(ntfy_module: NtfyModule) -> None:
    route = respx.post("http://ntfy.test/").mock(return_value=Response(200))
    result = await ntfy_module.send(title="Hello", message="World")
    assert result is True
    assert _sent_json(route) == {
        "topic": "test-topic",
        "title": "Hello",
        "message": "World",
        "priority": 3,
    }


@pytest.mark.asyncio
@respx.mock
async def test_ntfy_priority_capped(ntfy_module: NtfyModule) -> None:
    """Priority 'urgent' should be capped to 'high' (4) per config."""
    route = respx.post("http://ntfy.test/").mock(return_value=Response(200))
    await ntfy_module.send(title="Alert", message="msg", priority="urgent")
    assert _sent_json(route)["priority"] == 4


@pytest.mark.asyncio
@respx.mock
async def test_ntfy_topic_uses_agent_id(agent_ctx: AgentContext) -> None:
    """Topic template {agent_id} should be rendered."""
    mod = NtfyModule(
        agent_ctx=agent_ctx,
        credentials={"NTFY_URL": "http://ntfy.test"},
        config={"topic": "agents-{agent_id}"},
    )
    route = respx.post("http://ntfy.test/").mock(return_value=Response(200))
    await mod.send(title="t", message="m")
    assert _sent_json(route)["topic"] == "agents-test-agent-1"


@pytest.mark.asyncio
@respx.mock
async def test_ntfy_sends_non_ascii_title_and_tags_as_utf8(ntfy_module: NtfyModule) -> None:
    """A non-ASCII title or tag used to raise UnicodeEncodeError as a header value."""
    route = respx.post("http://ntfy.test/").mock(return_value=Response(200))
    await ntfy_module.send(
        title="Backup done \u2014 3 \u2705", message="h\u00e9llo", tags="warning, \u2705"
    )
    body = route.calls[0].request.content.decode("utf-8")
    sent = _sent_json(route)
    assert sent["title"] == "Backup done \u2014 3 \u2705"
    assert sent["message"] == "h\u00e9llo"
    assert sent["tags"] == ["warning", "\u2705"]
    assert route.calls[0].request.headers.get("Title") is None
    assert "Backup done" in body


@pytest.mark.asyncio
@respx.mock
async def test_ntfy_title_and_tags_stay_single_line_and_capped(ntfy_module: NtfyModule) -> None:
    route = respx.post("http://ntfy.test/").mock(return_value=Response(200))
    await ntfy_module.send(title="a\r\nb" + "x" * 300, message="m", tags="t1\n,t2")
    sent = _sent_json(route)
    assert sent["title"].startswith("a b") and len(sent["title"]) == 250
    assert sent["tags"] == ["t1", "t2"]


def test_ntfy_invalid_max_priority(agent_ctx: AgentContext) -> None:
    with pytest.raises(ValueError, match="max_priority"):
        NtfyModule(
            agent_ctx=agent_ctx,
            credentials={"NTFY_URL": "http://ntfy.test"},
            config={"max_priority": "critical"},  # not a valid level
        )


def test_ntfy_credential_not_exposed_in_config(ntfy_module: NtfyModule) -> None:
    """Credentials must not appear in the module's config dict."""
    assert "NTFY_URL" not in ntfy_module.config
    assert "NTFY_TOKEN" not in ntfy_module.config


def test_ntfy_declares_ntfy_token_as_optional() -> None:
    assert "NTFY_TOKEN" in NtfyModule.optional_credentials


@pytest.mark.asyncio
@respx.mock
async def test_ntfy_attaches_bearer_when_token_present(agent_ctx: AgentContext) -> None:
    """L2: when NTFY_TOKEN is supplied, send() must attach Authorization header."""
    mod = NtfyModule(
        agent_ctx=agent_ctx,
        credentials={"NTFY_URL": "http://ntfy.test", "NTFY_TOKEN": "tk-ntfy-example"},
        config={"topic": "t"},
    )
    route = respx.post("http://ntfy.test/").mock(return_value=Response(200))
    await mod.send(title="x", message="y")
    auth = route.calls[0].request.headers.get("Authorization")
    assert auth == "Bearer tk-ntfy-example"


@pytest.mark.asyncio
@respx.mock
async def test_ntfy_no_auth_header_when_token_absent(ntfy_module: NtfyModule) -> None:
    """Without NTFY_TOKEN in credentials, no Authorization header is sent."""
    route = respx.post("http://ntfy.test/").mock(return_value=Response(200))
    await ntfy_module.send(title="x", message="y")
    assert route.calls[0].request.headers.get("Authorization") is None


# ── SlackWebhookModule ────────────────────────────────────────────────────────


@pytest.fixture
def slack_module(agent_ctx: AgentContext) -> SlackWebhookModule:
    return SlackWebhookModule(
        agent_ctx=agent_ctx,
        credentials={"SLACK_WEBHOOK_URL": "http://hooks.test/slack"},
        config={},
    )


@pytest.mark.asyncio
@respx.mock
async def test_slack_send_success(slack_module: SlackWebhookModule) -> None:
    respx.post("http://hooks.test/slack").mock(return_value=Response(200))
    result = await slack_module.send(text="hello from agent")
    assert result is True


@pytest.mark.asyncio
@respx.mock
async def test_slack_escapes_mentions_and_links(slack_module: SlackWebhookModule) -> None:
    """Every Slack control sequence is formed from <...>; escaped, none can be."""
    import json

    route = respx.post("http://hooks.test/slack").mock(return_value=Response(200))
    await slack_module.send(
        text="<!channel> <!here> <!everyone> <@U123> <!subteam^S1> "
        "<https://attacker.example|https://sso.corp> a & b *bold*"
    )
    sent = json.loads(route.calls[0].request.content)["text"]
    assert sent == (
        "&lt;!channel&gt; &lt;!here&gt; &lt;!everyone&gt; &lt;@U123&gt; &lt;!subteam^S1&gt; "
        "&lt;https://attacker.example|https://sso.corp&gt; a &amp; b *bold*"
    )
    assert "<" not in sent and ">" not in sent


@pytest.mark.asyncio
@respx.mock
async def test_slack_escapes_ampersand_first(slack_module: SlackWebhookModule) -> None:
    """A pre-escaped entity is shown literally, not decoded into a live '<'."""
    import json

    route = respx.post("http://hooks.test/slack").mock(return_value=Response(200))
    await slack_module.send(text="&lt;!channel&gt;")
    assert json.loads(route.calls[0].request.content)["text"] == "&amp;lt;!channel&amp;gt;"


def test_slack_credential_not_in_config(slack_module: SlackWebhookModule) -> None:
    assert "SLACK_WEBHOOK_URL" not in slack_module.config


# ── DiscordWebhookModule ──────────────────────────────────────────────────────


@pytest.fixture
def discord_module(agent_ctx: AgentContext) -> DiscordWebhookModule:
    return DiscordWebhookModule(
        agent_ctx=agent_ctx,
        credentials={"DISCORD_WEBHOOK_URL": "http://hooks.test/discord"},
        config={},
    )


@pytest.mark.asyncio
@respx.mock
async def test_discord_send_success(discord_module: DiscordWebhookModule) -> None:
    respx.post("http://hooks.test/discord").mock(return_value=Response(200))
    result = await discord_module.send(content="hello")
    assert result is True


@pytest.mark.asyncio
@respx.mock
async def test_discord_truncates_long_content(discord_module: DiscordWebhookModule) -> None:
    respx.post("http://hooks.test/discord").mock(return_value=Response(200))
    long_msg = "x" * 2500
    await discord_module.send(content=long_msg)
    # Verify the request body was truncated
    import json

    sent_body = json.loads(respx.calls[0].request.content)
    assert len(sent_body["content"]) == 2000


@pytest.mark.asyncio
@respx.mock
async def test_discord_disables_all_mentions(discord_module: DiscordWebhookModule) -> None:
    import json

    route = respx.post("http://hooks.test/discord").mock(return_value=Response(200))
    await discord_module.send(content="@everyone @here <@&123> <@456>")
    sent = json.loads(route.calls[0].request.content)
    assert sent["allowed_mentions"] == {"parse": []}
    assert sent["content"] == "@everyone @here <@&123> <@456>"


def test_discord_credential_not_in_config(discord_module: DiscordWebhookModule) -> None:
    assert "DISCORD_WEBHOOK_URL" not in discord_module.config


# ── SmtpModule ────────────────────────────────────────────────────────────────

aiosmtplib = pytest.importorskip("aiosmtplib")

from scoped_mcp.exceptions import ScopeViolation
from scoped_mcp.modules.smtp import SmtpModule


@pytest.fixture
def smtp_module(agent_ctx) -> SmtpModule:
    return SmtpModule(
        agent_ctx=agent_ctx,
        credentials={
            "SMTP_HOST": "smtp.test",
            "SMTP_PORT": "587",
            "SMTP_USER": "user@test",
            "SMTP_PASSWORD": "s3cr3t",
        },
        config={
            "from_address": "noreply@test",
            "allowed_recipients": ["admin@test", "ops@test"],
        },
    )


@pytest.mark.asyncio
async def test_smtp_rejects_unlisted_recipient(smtp_module: SmtpModule) -> None:
    with pytest.raises(ScopeViolation, match="allowed_recipients"):
        await smtp_module.send(to="stranger@other.com", subject="hi", body="body")


@pytest.mark.asyncio
async def test_smtp_send_success(smtp_module: SmtpModule, monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import AsyncMock

    mock_send = AsyncMock()
    monkeypatch.setattr("scoped_mcp.modules.smtp.aiosmtplib.send", mock_send)
    result = await smtp_module.send(to="admin@test", subject="Test", body="Hello")
    assert result is True
    mock_send.assert_awaited_once()
    _, kwargs = mock_send.call_args
    assert kwargs["hostname"] == "smtp.test"
    assert kwargs["port"] == 587
    assert kwargs["start_tls"] is True


@pytest.mark.asyncio
async def test_smtp_multiple_allowed_recipients(
    smtp_module: SmtpModule, monkeypatch: pytest.MonkeyPatch
) -> None:
    from unittest.mock import AsyncMock

    mock_send = AsyncMock()
    monkeypatch.setattr("scoped_mcp.modules.smtp.aiosmtplib.send", mock_send)
    await smtp_module.send(to="ops@test", subject="s", body="b")
    mock_send.assert_awaited_once()


def test_smtp_missing_from_address_raises(agent_ctx) -> None:
    with pytest.raises(ValueError, match="from_address"):
        SmtpModule(
            agent_ctx=agent_ctx,
            credentials={
                "SMTP_HOST": "h",
                "SMTP_PORT": "587",
                "SMTP_USER": "u",
                "SMTP_PASSWORD": "p",
            },
            config={"allowed_recipients": ["a@b.com"]},
        )


def test_smtp_empty_allowed_recipients_raises(agent_ctx) -> None:
    with pytest.raises(ValueError, match="allowed_recipients"):
        SmtpModule(
            agent_ctx=agent_ctx,
            credentials={
                "SMTP_HOST": "h",
                "SMTP_PORT": "587",
                "SMTP_USER": "u",
                "SMTP_PASSWORD": "p",
            },
            config={"from_address": "noreply@test", "allowed_recipients": []},
        )


def test_smtp_credential_not_in_config(smtp_module: SmtpModule) -> None:
    assert "SMTP_PASSWORD" not in smtp_module.config
    assert "SMTP_USER" not in smtp_module.config


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "lookalike",
    [
        "admin@test.attacker.example",  # an allowed address as a prefix
        "evil-admin@test",  # as a suffix
        "admin@test, attacker@evil.example",  # a second recipient appended
        " admin@test",
    ],
)
async def test_smtp_refuses_lookalike_recipients(
    smtp_module: SmtpModule, monkeypatch: pytest.MonkeyPatch, lookalike: str
) -> None:
    from unittest.mock import AsyncMock

    mock_send = AsyncMock()
    monkeypatch.setattr("scoped_mcp.modules.smtp.aiosmtplib.send", mock_send)
    with pytest.raises(ScopeViolation, match="allowed_recipients"):
        await smtp_module.send(to=lookalike, subject="s", body="b")
    mock_send.assert_not_awaited()


@pytest.mark.asyncio
async def test_smtp_recipient_match_is_case_sensitive_by_design(
    smtp_module: SmtpModule, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exact string match: a differently-cased address is not on the list."""
    from unittest.mock import AsyncMock

    monkeypatch.setattr("scoped_mcp.modules.smtp.aiosmtplib.send", AsyncMock())
    with pytest.raises(ScopeViolation):
        await smtp_module.send(to="ADMIN@test", subject="s", body="b")


@pytest.mark.asyncio
async def test_smtp_message_is_addressed_to_exactly_the_validated_recipient(
    smtp_module: SmtpModule, monkeypatch: pytest.MonkeyPatch
) -> None:
    from unittest.mock import AsyncMock

    mock_send = AsyncMock()
    monkeypatch.setattr("scoped_mcp.modules.smtp.aiosmtplib.send", mock_send)
    await smtp_module.send(to="ops@test", subject="s", body="b")
    (msg,), kwargs = mock_send.call_args
    assert msg["To"] == "ops@test"
    assert msg.get_all("To") == ["ops@test"]
    assert msg.get_all("Cc") is None and msg.get_all("Bcc") is None
    # No explicit envelope list: aiosmtplib takes the recipients from these headers.
    assert kwargs.get("recipients") in (None, ["ops@test"], "ops@test")

"""Tests for ArgumentFilterMiddleware (v0.9 hardening)."""

from __future__ import annotations

import base64
import urllib.parse

import pytest
import structlog

from scoped_mcp.contrib.arg_filter import ArgumentFilterMiddleware
from scoped_mcp.exceptions import ConfigError


async def _passthrough() -> str:
    return "OK"


# ── Plain-text matches ───────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_block_pattern_in_plain_text() -> None:
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "creds", "pattern": "password", "fields": ["*"], "action": "block"}],
        agent_id="a1",
    )
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="filesystem_write_file",
            kwargs={"text": "my password is hunter2"},
            call_next=_passthrough,
        )


@pytest.mark.asyncio
async def test_warn_lets_call_through() -> None:
    """A warn rule passes the call and logs the field name, never the value.

    Read through structlog.testing.capture_logs(): caplog never receives structlog's
    default output, so a caplog read here would pass whatever was logged.
    """
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "warn-creds", "pattern": "password", "fields": ["*"], "action": "warn"}],
        agent_id="a1",
    )
    secret = "my password is warn-value-must-not-log"
    with structlog.testing.capture_logs() as logs:
        result = await mw(
            agent_ctx=None,
            tool_name="filesystem_write_file",
            kwargs={"text": secret},
            call_next=_passthrough,
        )
    assert result == "OK"
    warned = [e for e in logs if e["event"] == "argument_filter_warning"]
    assert len(warned) == 1
    assert warned[0]["field_name"] == "text"
    assert warned[0]["filter_name"] == "warn-creds"
    assert "warn-value-must-not-log" not in repr(logs)


@pytest.mark.asyncio
async def test_no_match_passes_through() -> None:
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "creds", "pattern": "password", "fields": ["*"], "action": "block"}],
        agent_id="a1",
    )
    result = await mw(
        agent_ctx=None,
        tool_name="filesystem_read_file",
        kwargs={"path": "/tmp/safe.txt"},
        call_next=_passthrough,
    )
    assert result == "OK"


# ── Field scoping ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_field_scope_limits_inspection() -> None:
    """Pattern in a non-listed field is ignored."""
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "trav", "pattern": r"\.\./", "fields": ["path"], "action": "block"}],
        agent_id="a1",
    )
    # Pattern is in 'description', not 'path' — should pass
    result = await mw(
        agent_ctx=None,
        tool_name="filesystem_write_file",
        kwargs={"path": "/tmp/safe.txt", "description": "use ../../../"},
        call_next=_passthrough,
    )
    assert result == "OK"


@pytest.mark.asyncio
async def test_field_scope_blocks_when_in_listed_field() -> None:
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "trav", "pattern": r"\.\./", "fields": ["path"], "action": "block"}],
        agent_id="a1",
    )
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="filesystem_read_file",
            kwargs={"path": "../../etc/passwd"},
            call_next=_passthrough,
        )


# ── Encoding-aware matching ──────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_base64_decode_match() -> None:
    payload = base64.b64encode(b"my password leaked").decode()
    mw = ArgumentFilterMiddleware(
        rules=[
            {
                "name": "b64-creds",
                "pattern": "password",
                "fields": ["*"],
                "action": "block",
                "decode": ["base64"],
            }
        ],
        agent_id="a1",
    )
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="some_tool",
            kwargs={"data": payload},
            call_next=_passthrough,
        )


@pytest.mark.asyncio
async def test_url_decode_match() -> None:
    payload = urllib.parse.quote("password=hunter2")
    mw = ArgumentFilterMiddleware(
        rules=[
            {
                "name": "url-creds",
                "pattern": "password",
                "fields": ["*"],
                "action": "block",
                "decode": ["url"],
            }
        ],
        agent_id="a1",
    )
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="some_tool",
            kwargs={"q": payload},
            call_next=_passthrough,
        )


@pytest.mark.asyncio
async def test_decode_failure_falls_back_to_raw_match() -> None:
    """If base64 decode fails, the raw string is still matched."""
    mw = ArgumentFilterMiddleware(
        rules=[
            {
                "name": "creds",
                "pattern": "password",
                "fields": ["*"],
                "action": "block",
                "decode": ["base64"],
            }
        ],
        agent_id="a1",
    )
    # 'my password' is not valid base64 — decode fails, raw match still triggers
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="some_tool",
            kwargs={"data": "my password"},
            call_next=_passthrough,
        )


# ── Decode size cap ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_large_base64_is_decoded_and_oversized_fails_closed() -> None:
    """Since 1.24.0 a 100 KB decode is scanned (the 64 KiB cap that skipped it is gone),
    and a value whose decodings exceed the cap blocks instead of passing unscanned."""
    from scoped_mcp.contrib import _decode

    mw = ArgumentFilterMiddleware(
        rules=[
            {
                "name": "creds",
                "pattern": "X" * 50,  # only matches in decoded form
                "fields": ["*"],
                "action": "block",
                "decode": ["base64"],
            }
        ],
        agent_id="a1",
    )
    big = base64.b64encode(b"X" * 100_000).decode()  # ~133 KB raw, ~100 KB decoded
    with pytest.raises(ConfigError):
        await mw(agent_ctx=None, tool_name="t", kwargs={"data": big}, call_next=_passthrough)

    huge = base64.b64encode(b"Y" * (_decode.MAX_DECODED_BYTES + 1)).decode()
    with pytest.raises(ConfigError):
        await mw(agent_ctx=None, tool_name="t", kwargs={"data": huge}, call_next=_passthrough)


# ── Block-before-warn ordering ───────────────────────────────────────────────


@pytest.mark.asyncio
async def test_block_evaluated_before_warn() -> None:
    """When both a block and a warn rule match, the block wins (short-circuit).
    This guarantees a violating call cannot 'warn-only' through the middleware
    when an explicit block rule also covers it."""
    mw = ArgumentFilterMiddleware(
        rules=[
            {"name": "warn-only", "pattern": "secret", "fields": ["*"], "action": "warn"},
            {"name": "blocker", "pattern": "secret", "fields": ["*"], "action": "block"},
        ],
        agent_id="a1",
    )
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="some_tool",
            kwargs={"text": "the secret value"},
            call_next=_passthrough,
        )


# ── Value-not-logged invariant ───────────────────────────────────────────────


@pytest.mark.asyncio
async def test_value_never_appears_in_log() -> None:
    """Block log entry must contain field name and rule name, but never the
    matched value — preserves audit log redaction guarantees.

    Read through structlog.testing.capture_logs(), as tests/test_audit.py does. The
    earlier caplog read never received structlog's default output, so it passed even
    when the value was logged as the field name.
    """
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "creds", "pattern": "password", "fields": ["*"], "action": "block"}],
        agent_id="a1",
    )
    secret = "hunter2-do-not-log-this-anywhere"
    with structlog.testing.capture_logs() as logs, pytest.raises(ConfigError):
        await mw(
            agent_ctx=None,
            tool_name="some_tool",
            kwargs={"text": f"my password is {secret}"},
            call_next=_passthrough,
        )
    blocked = [e for e in logs if e["event"] == "argument_filter_blocked"]
    assert len(blocked) == 1
    assert blocked[0]["field_name"] == "text"
    assert blocked[0]["filter_name"] == "creds"
    assert secret not in repr(logs)


# ── Construction-time validation ─────────────────────────────────────────────


def test_invalid_pattern_rejected_at_construction() -> None:
    with pytest.raises(ValueError, match="not a valid regex"):
        ArgumentFilterMiddleware(
            rules=[{"name": "bad", "pattern": "[unclosed", "fields": ["*"], "action": "block"}],
            agent_id="a1",
        )


def test_invalid_action_rejected_at_construction() -> None:
    with pytest.raises(ValueError, match="action"):
        ArgumentFilterMiddleware(
            rules=[{"name": "x", "pattern": ".*", "fields": ["*"], "action": "kill-the-process"}],
            agent_id="a1",
        )


def test_invalid_decode_rejected_at_construction() -> None:
    with pytest.raises(ValueError, match="decode"):
        ArgumentFilterMiddleware(
            rules=[
                {
                    "name": "x",
                    "pattern": ".*",
                    "fields": ["*"],
                    "action": "block",
                    "decode": ["rot13"],
                }
            ],
            agent_id="a1",
        )


def test_empty_fields_rejected_at_construction() -> None:
    with pytest.raises(ValueError, match="fields"):
        ArgumentFilterMiddleware(
            rules=[{"name": "x", "pattern": ".*", "fields": [], "action": "block"}],
            agent_id="a1",
        )


# ── Case sensitivity ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_case_insensitive_match() -> None:
    mw = ArgumentFilterMiddleware(
        rules=[
            {
                "name": "creds",
                "pattern": "password",
                "fields": ["*"],
                "action": "block",
                "case_insensitive": True,
            }
        ],
        agent_id="a1",
    )
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="some_tool",
            kwargs={"text": "my PASSWORD is hunter2"},
            call_next=_passthrough,
        )


@pytest.mark.asyncio
async def test_case_sensitive_default() -> None:
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "creds", "pattern": "password", "fields": ["*"], "action": "block"}],
        agent_id="a1",
    )
    # Default is case-sensitive — uppercase variant should pass through
    result = await mw(
        agent_ctx=None,
        tool_name="some_tool",
        kwargs={"text": "my PASSWORD is fine"},
        call_next=_passthrough,
    )
    assert result == "OK"


# ── Non-string args ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_non_string_args_are_skipped() -> None:
    """Filter only inspects top-level string args; ints/dicts are ignored."""
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "creds", "pattern": "password", "fields": ["*"], "action": "block"}],
        agent_id="a1",
    )
    result = await mw(
        agent_ctx=None,
        tool_name="some_tool",
        kwargs={"count": 42, "options": {"nested": "password"}},  # nested not walked
        call_next=_passthrough,
    )
    assert result == "OK"


# ── L1 regression: urlsafe_base64 decode step (audit v0.9 L1) ────────────────


@pytest.mark.asyncio
async def test_urlsafe_base64_decode_match() -> None:
    """A URL-safe-base64-encoded payload (e.g., JWT body) is matched when
    decode: [urlsafe_base64] is configured. Standard base64 alphabet rejects
    '-' and '_'; URL-safe alphabet uses them."""
    payload = base64.urlsafe_b64encode(b"my-password?_leaked").decode().rstrip("=")
    mw = ArgumentFilterMiddleware(
        rules=[
            {
                "name": "url-safe-creds",
                "pattern": "password",
                "fields": ["*"],
                "action": "block",
                "decode": ["urlsafe_base64"],
            }
        ],
        agent_id="a1",
    )
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="some_tool",
            kwargs={"jwt_body": payload},
            call_next=_passthrough,
        )


def test_standard_base64_does_not_decode_urlsafe_alphabet() -> None:
    """The two alphabets are distinct: a URL-safe payload containing '-' or '_' decodes
    whole only under urlsafe_base64. (Its standard-alphabet runs may still decode in
    part, which is more coverage, not less.)"""
    from scoped_mcp.contrib._decode import decode_candidates

    plaintext = "my-password?_leaked"
    payload = base64.urlsafe_b64encode(plaintext.encode()).decode().rstrip("=")
    assert "_" in payload or "-" in payload  # sanity-check the test premise
    assert plaintext not in decode_candidates(payload, ["base64"])
    assert plaintext in decode_candidates(payload, ["urlsafe_base64"])


# ── L3 regression: block error does not leak rule/field names (audit v0.9 L3)


@pytest.mark.asyncio
async def test_block_error_message_does_not_leak_rule_or_field_name() -> None:
    """The agent-facing ConfigError message must not include the filter rule
    name or the matched field name — those are recoverable via probe-and-observe.
    The structured audit log emitted before the raise retains the full detail
    (verified independently in audit.py tests)."""
    mw = ArgumentFilterMiddleware(
        rules=[
            {
                "name": "VERY-SPECIFIC-RULE-NAME-XYZ",
                "pattern": "password",
                "fields": ["secret_field_name"],
                "action": "block",
            }
        ],
        agent_id="a1",
    )
    with pytest.raises(ConfigError) as exc_info:
        await mw(
            agent_ctx=None,
            tool_name="some_tool",
            kwargs={"secret_field_name": "my password"},
            call_next=_passthrough,
        )

    error_text = str(exc_info.value)
    assert "VERY-SPECIFIC-RULE-NAME-XYZ" not in error_text
    assert "secret_field_name" not in error_text


@pytest.mark.asyncio
async def test_field_scoped_block_checks_fields_after_a_non_matching_one() -> None:
    """Argument order must not bypass a field-scoped rule (vikunja#1219).

    ``title`` comes first and is not in the rule's fields; the scan has to skip it and
    still reach ``body``.
    """
    mw = ArgumentFilterMiddleware(
        rules=[{"name": "creds", "pattern": "password", "fields": ["body"], "action": "block"}],
        agent_id="a1",
    )
    with pytest.raises(ConfigError, match="argument filter policy"):
        await mw(
            agent_ctx=None,
            tool_name="vikunja_task_create",
            kwargs={"title": "x", "body": "the password is here"},
            call_next=_passthrough,
        )

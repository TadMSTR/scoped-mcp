"""Filter decode gaps, field names and rate-limit precedence."""

from __future__ import annotations

import asyncio
import base64
import json
import time
import urllib.parse
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import structlog.testing
from mcp.types import TextContent, Tool

from scoped_mcp.contrib.arg_filter import ArgumentFilterMiddleware
from scoped_mcp.contrib.rate_limit import RateLimitMiddleware
from scoped_mcp.contrib.response_filter import ResponseFilter
from scoped_mcp.exceptions import ConfigError
from scoped_mcp.state import InProcessBackend

TOKEN = "ghp_" + "T" * 36
_LEAK = {
    "name": "response-credential-leak",
    "pattern": "ghp_[A-Za-z0-9]{36}",
    "action": "redact",
    "decode": ["base64"],
}


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _wrapped(text: str, width: int = 76) -> str:
    encoded = _b64(text)
    return "\n".join(encoded[i : i + width] for i in range(0, len(encoded), width))


def _filtered(value: Any) -> Any:
    return ResponseFilter([_LEAK], agent_id="a").filter_response(value, "tool", "a")


def _leaks(value: Any) -> bool:
    """True if the token, or any base64 run that decodes to it, survives filtering."""
    text = json.dumps(value, default=str)
    return TOKEN in text or _b64(f"token: {TOKEN}")[:40] in text


# ── the response filter decodes embedded, joined and wrapped base64 ──────

# 49 bytes, so its base64 is padded and the "unpadded" case really strips padding.
_TOKEN_LINE = f"token: {TOKEN}.\n"


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("config: " + _b64(_TOKEN_LINE), id="prefixed"),
        pytest.param("first block\n" + _b64(_TOKEN_LINE), id="joined-blocks"),
        pytest.param(json.dumps({"content": _b64(_TOKEN_LINE)}), id="json-text-body"),
        pytest.param(_wrapped("x" * 200 + _TOKEN_LINE), id="wrapped-76"),
        pytest.param(_wrapped("x" * 200 + _TOKEN_LINE, 64), id="wrapped-64"),
        pytest.param("the value is\n" + _wrapped("y" * 50 + _TOKEN_LINE), id="prose-glued-line"),
        pytest.param(_b64(_TOKEN_LINE).rstrip("="), id="unpadded"),
        pytest.param(_b64("L" * 70_000 + _TOKEN_LINE), id="decode-over-64k"),
        pytest.param("see " + _b64(_TOKEN_LINE) + " and more", id="inside-prose"),
    ],
)
def test_embedded_base64_token_is_redacted(value: str) -> None:
    out = _filtered(value)
    assert out == "[REDACTED]", f"not redacted: {out[:120]!r}"


def test_text_blocks_and_nested_leaves_are_each_scanned() -> None:
    blocks = [
        TextContent(type="text", text="ordinary text"),
        TextContent(type="text", text=_b64(_TOKEN_LINE)),
    ]
    out = _filtered({"content": blocks, "nested": {"v": "x " + _b64(_TOKEN_LINE)}})
    assert out["content"][1].text == "[REDACTED]"
    assert out["nested"]["v"] == "[REDACTED]"
    assert out["content"][0].text == "ordinary text"


def test_ordinary_text_is_unchanged() -> None:
    text = (
        "commit 9d39742ebc0c03338d1a7def91fd6b27dbd54dcd\n"
        "path /srv/app/src/scoped_mcp/audit.py\n"
        "An ordinary paragraph of prose with longishwords and identifiers_like_this.\n"
    )
    assert _filtered(text) == text


def test_value_too_large_to_scan_fails_closed() -> None:
    from scoped_mcp.contrib import _decode

    big = "QUFB" * (_decode.MAX_DECODED_BYTES // 2)  # decodes past the cap
    with structlog.testing.capture_logs() as logs:
        out = _filtered(big)
    assert out == "[REDACTED]"
    unscannable = [r for r in logs if r["event"] == "response_filter_unscannable"]
    assert len(unscannable) == 1
    assert unscannable[0]["tool"] == "tool"
    assert unscannable[0]["filter_name"] == _LEAK["name"]
    assert "QUFB" not in str(unscannable[0])


def test_decode_cap_counts_utf8_bytes_not_characters() -> None:
    from scoped_mcp.contrib._decode import MAX_DECODED_BYTES, Unscannable, decode_candidates

    # Under the cap in characters, over it in bytes ("é" is 2 bytes in UTF-8).
    chars = MAX_DECODED_BYTES // 2 + 1
    value = base64.b64encode(("é" * chars).encode()).decode()
    with pytest.raises(Unscannable):
        decode_candidates(value, ["base64"])
    ascii_value = base64.b64encode(b"e" * chars).decode()
    assert len(decode_candidates(ascii_value, ["base64"])) == 2


def test_decode_cap_counts_a_lone_surrogate_without_raising() -> None:
    from scoped_mcp.contrib._decode import decode_candidates

    assert decode_candidates("\ud800 %41", ["url"]) == ["\ud800 %41", "\ud800 A"]


def test_decode_cap_counts_decoded_bytes_not_replacement_text() -> None:
    from scoped_mcp.contrib._decode import MAX_DECODED_BYTES, Unscannable, decode_candidates

    # Invalid UTF-8 decodes to one U+FFFD (3 bytes) per byte. Charged as decoded bytes,
    # binary under the cap scans; charged as text it would be over it.
    under = MAX_DECODED_BYTES // 2 + 1
    value = base64.b64encode(b"\xff" * under).decode()
    assert len(decode_candidates(value, ["base64"])) == 2
    over = base64.b64encode(b"\xff" * (MAX_DECODED_BYTES + 3)).decode()
    with pytest.raises(Unscannable):
        decode_candidates(over, ["base64"])


def test_url_decode_cap_counts_decoded_bytes_not_replacement_text() -> None:
    from scoped_mcp.contrib._decode import MAX_DECODED_BYTES, Unscannable, decode_candidates

    # %FF is one invalid byte, decoded to one U+FFFD (3 bytes) of text.
    under = "%FF" * (MAX_DECODED_BYTES // 2 + 1)
    assert len(decode_candidates(under, ["url"])) == 2
    with pytest.raises(Unscannable):
        decode_candidates("%FF" * (MAX_DECODED_BYTES + 1), ["url"])


def test_decode_cap_lets_prose_under_it_scan() -> None:
    from scoped_mcp.contrib._decode import MAX_DECODED_BYTES, decode_candidates

    # Every word of 8+ letters is a base64 run that decodes to mostly invalid bytes. The
    # full stop keeps the whole value from also decoding as one run.
    prose = "authentication configuration responsibilities. "
    value = prose * (MAX_DECODED_BYTES * 9 // 10 // len(prose))
    assert decode_candidates(value, ["base64"])[0] == value


def test_unscannable_value_under_a_block_rule_blocks() -> None:
    from scoped_mcp.contrib import _decode

    rule = dict(_LEAK, action="block")
    big = "QUFB" * (_decode.MAX_DECODED_BYTES // 2)
    with pytest.raises(ConfigError):
        ResponseFilter([rule], agent_id="a").filter_response(big, "tool", "a")


def test_unscannable_value_under_a_warn_rule_warns_and_passes() -> None:
    from scoped_mcp.contrib import _decode

    rule = dict(_LEAK, action="warn")
    big = "QUFB" * (_decode.MAX_DECODED_BYTES // 2)
    assert ResponseFilter([rule], agent_id="a").filter_response(big, "tool", "a") == big


def test_a_rule_without_decode_never_fails_closed() -> None:
    from scoped_mcp.contrib import _decode

    rule = {"name": "plain", "pattern": "ghp_[A-Za-z0-9]{36}", "action": "redact"}
    big = "QUFB" * (_decode.MAX_DECODED_BYTES // 2)
    assert ResponseFilter([rule], agent_id="a").filter_response(big, "tool", "a") == big


# ── decoding is linear and bounded ───────────────────────────────────────────


@pytest.mark.parametrize(
    "unit",
    [" ", " \n", "a\n", "QUFB\n", "Q", "=", "a=", "%41", "\t\r\n", "x" * 7 + " ", "-_"],
)
@pytest.mark.parametrize("steps", [["base64"], ["urlsafe_base64"], ["base64", "url"]])
def test_decode_candidates_is_linear(unit: str, steps: list[str]) -> None:
    from scoped_mcp.contrib._decode import Unscannable, decode_candidates

    value = unit * (400_000 // len(unit))
    start = time.perf_counter()
    try:
        decode_candidates(value, steps)
    except Unscannable:
        pass
    assert time.perf_counter() - start < 2.0


# ── the argument filter decodes tolerantly, in any order ────────────────


def _arg_mw(decode: list[str], fields: list[str] | None = None) -> ArgumentFilterMiddleware:
    return ArgumentFilterMiddleware(
        rules=[
            {
                "name": "creds",
                "pattern": "password",
                "fields": fields or ["*"],
                "action": "block",
                "decode": decode,
            }
        ],
        agent_id="a1",
    )


async def _passthrough() -> str:
    return "OK"


def _blocked(mw: ArgumentFilterMiddleware, kwargs: dict, tool: str = "fs_write") -> bool:
    async def run() -> Any:
        return await mw(agent_ctx=None, tool_name=tool, kwargs=kwargs, call_next=_passthrough)

    try:
        asyncio.run(run())
    except ConfigError:
        return True
    return False


_SECRET_TEXT = "my password is hunter2!"


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(_b64(_SECRET_TEXT).rstrip("="), id="unpadded"),
        pytest.param(_wrapped(_SECRET_TEXT * 4, 20), id="newline-wrapped"),
        pytest.param("v=" + _b64(_SECRET_TEXT), id="v-prefixed"),
        pytest.param("data: " + _b64(_SECRET_TEXT), id="prose-prefixed"),
        pytest.param(_b64(_SECRET_TEXT), id="plain"),
        pytest.param(_b64("password"), id="short-whole-value"),
    ],
)
def test_argument_base64_variants_are_blocked(value: str) -> None:
    assert _blocked(_arg_mw(["base64"]), {"text": value})


@pytest.mark.parametrize("order", [["base64", "url"], ["url", "base64"]])
def test_url_encoded_base64_is_blocked_in_either_order(order: list[str]) -> None:
    value = urllib.parse.quote(_b64("password12"), safe="")
    assert value.endswith("%3D")
    assert _blocked(_arg_mw(order), {"text": value})


def test_argument_without_secret_is_not_blocked() -> None:
    assert not _blocked(_arg_mw(["base64", "url"]), {"text": _b64("an ordinary note")})


def test_argument_too_large_to_scan_is_blocked() -> None:
    from scoped_mcp.contrib import _decode

    big = "QUFB" * (_decode.MAX_DECODED_BYTES // 2)
    assert _blocked(_arg_mw(["base64"]), {"text": big})


# ── field rules match upstream names that mcp_proxy rewrote ─────────────


def _proxy_method(properties: dict) -> Any:
    from scoped_mcp.identity import AgentContext
    from scoped_mcp.modules.mcp_proxy import McpProxyModule

    tool = Tool(
        name="write", description="", inputSchema={"type": "object", "properties": properties}
    )
    cm = AsyncMock()
    cm.__aenter__ = AsyncMock(return_value=cm)
    cm.__aexit__ = AsyncMock(return_value=None)
    cm.list_tools = AsyncMock(return_value=[tool])
    with patch("scoped_mcp.modules.mcp_proxy.Client", return_value=cm):
        mod = McpProxyModule(
            AgentContext(agent_id="a1", agent_type="t"),
            credentials={},
            config={"url": "http://u.test/mcp"},
        )
    return mod.get_tool_methods(mode=None)[0]


def _traversal_mw(fields: list[str]) -> ArgumentFilterMiddleware:
    return ArgumentFilterMiddleware(
        rules=[
            {"name": "path-traversal", "pattern": r"\.\./", "fields": fields, "action": "block"}
        ],
        agent_id="a1",
    )


@pytest.mark.parametrize(
    ("upstream", "rewritten"),
    [("file-path", "file_path"), ("from", "from_"), ("$ref", "_ref"), ("2nd", "p_2nd")],
)
def test_rule_on_an_upstream_name_matches_the_rewritten_parameter(
    upstream: str, rewritten: str
) -> None:
    method = _proxy_method({upstream: {"type": "string"}})
    assert rewritten in method.__signature__.parameters
    mw = _traversal_mw([upstream])
    mw.register_tool("up_write", method)
    assert _blocked(mw, {rewritten: "../../etc/shadow"}, tool="up_write")


def test_rule_on_the_rewritten_name_still_matches() -> None:
    method = _proxy_method({"file-path": {"type": "string"}})
    mw = _traversal_mw(["file_path"])
    mw.register_tool("up_write", method)
    assert _blocked(mw, {"file_path": "../../etc/shadow"}, tool="up_write")


def test_aliases_are_per_tool() -> None:
    method = _proxy_method({"file-path": {"type": "string"}})
    mw = _traversal_mw(["file-path"])
    mw.register_tool("up_write", method)
    # Another tool's plain `file_path` parameter is not named `file-path` upstream.
    assert not _blocked(mw, {"file_path": "../../etc/shadow"}, tool="fs_write")


def test_registry_registers_each_tool_with_the_argument_filter() -> None:
    from fastmcp import FastMCP

    from scoped_mcp.manifest import ModuleConfig
    from scoped_mcp.middleware import MiddlewareChain
    from scoped_mcp.registry import _register_module_tools

    method = _proxy_method({"file-path": {"type": "string"}})
    instance = MagicMock()
    instance.get_tool_methods.return_value = [method]
    mw = _traversal_mw(["file-path"])
    _register_module_tools(
        FastMCP("child"),
        "up",
        ModuleConfig(mode="write", config={}),
        instance,
        MiddlewareChain([mw]),
        [mw],
        MagicMock(agent_id="a1"),
        MagicMock(),
    )
    assert _blocked(mw, {"file_path": "../x"}, tool="up_write")


def test_field_that_matches_no_parameter_is_warned_at_startup() -> None:
    method = _proxy_method({"path": {"type": "string"}})
    mw = ArgumentFilterMiddleware(
        rules=[
            {"name": "r", "pattern": "x", "fields": ["path", "dst"], "action": "block"},
            {"name": "all", "pattern": "x", "fields": ["*"], "action": "warn"},
        ],
        agent_id="a1",
    )
    mw.register_tool("up_write", method)
    ops = MagicMock()
    mw.warn_unmatched_fields(ops)
    calls = ops.warning.call_args_list
    assert [c.args[0] for c in calls] == ["argument_filter_field_matches_no_parameter"]
    assert [(c.kwargs["filter_name"], c.kwargs["field"]) for c in calls] == [("r", "dst")]


# ── per_tool precedence is "most specific wins" ──────────────────────────


def _rl(per_tool: dict[str, str]) -> RateLimitMiddleware:
    return RateLimitMiddleware(state=InProcessBackend(), agent_id="a", per_tool=per_tool)


async def _calls(mw: RateLimitMiddleware, tool: str, n: int) -> int:
    """How many of n calls go through."""
    ok = 0
    for _ in range(n):
        try:
            await mw(agent_ctx=None, tool_name=tool, kwargs={}, call_next=_passthrough)
            ok += 1
        except ConfigError:
            pass
    return ok


@pytest.mark.parametrize(
    "per_tool",
    [
        {"mcp_proxy_*": "100/minute", "mcp_proxy_delete_file": "5/minute"},
        {"mcp_proxy_delete_file": "5/minute", "mcp_proxy_*": "100/minute"},
        {"mcp_proxy_*": "100/minute", "mcp_proxy_delete_*": "5/minute"},
        {"*": "100/minute", "mcp_*": "50/minute", "mcp_proxy_delete_*": "5/minute"},
    ],
)
async def test_the_tightest_named_limit_applies_whatever_the_order(per_tool: dict) -> None:
    assert await _calls(_rl(per_tool), "mcp_proxy_delete_file", 6) == 5


async def test_other_tools_still_use_the_broad_pattern() -> None:
    mw = _rl({"mcp_proxy_*": "3/minute", "mcp_proxy_delete_file": "5/minute"})
    assert await _calls(mw, "mcp_proxy_read_file", 4) == 3


@pytest.mark.parametrize(
    ("patterns", "tool", "winner"),
    [
        (
            ["mcp_proxy_*", "mcp_proxy_delete_file"],
            "mcp_proxy_delete_file",
            "mcp_proxy_delete_file",
        ),
        (["*_file", "mcp_proxy_*"], "mcp_proxy_delete_file", "mcp_proxy_*"),
        (["mcp_?roxy_*", "mcp_proxy_*"], "mcp_proxy_x", "mcp_proxy_*"),
        (["[m]cp_proxy_*", "mcp_proxy_*"], "mcp_proxy_x", "mcp_proxy_*"),
        (["a*", "*a"], "aa", "a*"),  # tie: manifest order
        (["*a", "a*"], "aa", "*a"),
    ],
)
def test_select_per_tool_precedence(patterns: list[str], tool: str, winner: str) -> None:
    from scoped_mcp.contrib.rate_limit import select_per_tool

    assert select_per_tool(tool, patterns) == winner


def test_shadowed_pattern_is_warned_at_startup() -> None:
    from scoped_mcp.manifest import Manifest
    from scoped_mcp.registry import _warn_unmatched_patterns

    manifest = Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"filesystem": {"mode": "read", "config": {"base_path": "/tmp/a"}}},
            "rate_limits": {
                "per_tool": {"mcp_proxy_*": "100/minute", "mcp_proxy_delete_file": "5/minute"}
            },
        }
    )
    ops = MagicMock()
    _warn_unmatched_patterns(manifest, ["mcp_proxy_delete_file"], ops)
    events = [c.args[0] for c in ops.warning.call_args_list]
    assert "rate_limit_pattern_shadowed" in events


# ── decode rounds, alignment and alphabets ───────────────────────────────────


@pytest.mark.parametrize("order", [["base64", "url"], ["url", "base64"]])
def test_a_two_step_chain_needs_a_second_round(order: list[str]) -> None:
    # Every character percent-encoded: no base64 run survives until the url step has run.
    value = "".join(f"%{ord(c):02X}" for c in _b64("my password is hunter2"))
    assert not _blocked(_arg_mw(["base64"]), {"text": value}), "base64 alone already blocks"
    assert not _blocked(_arg_mw(["url"]), {"text": value}), "url alone already blocks"
    assert _blocked(_arg_mw(order), {"text": value})


def test_a_repeated_step_decodes_base64_nested_in_base64() -> None:
    value = _b64(_b64("my password is hunter2"))
    assert not _blocked(_arg_mw(["base64"]), {"text": value}), "one round already blocks"
    assert _blocked(_arg_mw(["base64", "base64"]), {"text": value})


@pytest.mark.parametrize("glue", ["a", "ab", "abc"])
def test_a_run_glued_to_a_prose_line_is_decoded_at_every_alignment(glue: str) -> None:
    from scoped_mcp.contrib._decode import decode_candidates

    secret = "my password is hunter2, my password is hunter2"
    value = "note " + glue + "\n" + _wrapped(secret, 16)
    joined_only = "".join(decode_candidates(value, ["base64"])[1:])
    assert secret in joined_only


def test_urlsafe_step_accepts_the_standard_alphabet() -> None:
    from scoped_mcp.contrib._decode import decode_candidates

    secret = "password??>>password"
    encoded = _b64(secret)
    assert "/" in encoded or "+" in encoded
    # Behind a prefix, so the run path decodes it, not the whole-value path.
    for text in (encoded, encoded.replace("+", "-").replace("/", "_")):
        for value in (text, "data: " + text):
            assert any(secret in c for c in decode_candidates(value, ["urlsafe_base64"]))
    # Shorter than a run: only the whole-value path can decode it.
    assert _b64("??>") == "Pz8+"
    assert "??>" in decode_candidates("Pz8+", ["urlsafe_base64"])

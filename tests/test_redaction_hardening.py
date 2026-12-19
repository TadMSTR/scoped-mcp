"""Redaction hardening: linear pattern passes, valid JSON after the record pass, and key
names in any case style."""

from __future__ import annotations

import json
import logging
import pathlib
import time

import pytest
import structlog

from scoped_mcp.audit import (
    _BEARER_RE,
    _GH_PAT_RE,
    _JWT_RE,
    _LONG_HEX_RE,
    _VAULT_TOKEN_RE,
    _key_looks_sensitive,
    _redact_string,
    _sanitize_value,
    audited,
    configure_audit,
    configure_logging,
    configure_value_redaction,
    get_ops_logger,
)
from scoped_mcp.identity import AgentContext

# Built at runtime, like the other sentinels: a complete literal here would be picked up by
# secret scanners over any session that reads this file.
_JWT = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJhZ2VudCJ9", "c2lnbmF0dXJlLXNpZ25hdHVyZQ"])
_PW = "p4ss" + "-w0rd"
_USERINFO_URL = "https://u:" + _PW + "@h/x"

# ── every pattern pass is linear ─────────────────────────────────────────

# Run shapes that make a backtracking pattern rescan the rest of the run from every start.
# Each is repeated to 200 KB. "-eyJ" is the reported one; the rest probe the same
# start/fail structure against every other pattern, and against the JWT fix itself
# (many segment starts, a valid token only at the very end, near-miss segment lengths).
_HOSTILE_UNITS = [
    "-eyJ",
    "-eyJa",
    "eyJ-",
    "-eyJaaaaaaaaaaaa.",
    "-eyJaaaaaaaaaaaa.aaaaaaaaaaaa.",
    "aaaaaaaaaaaaa.",
    "eyJaaaaaaaaa.aaaaaaaaa.",
    "-",
    "bearer ",
    "Bearer \t-",
    "bearer aaaaaaa ",
    "abcdef0123-",
    "ghp_",
    "-ghp_aaaa",
    "-hvs.",
    "-s.",
    " s.aaaaaaaaaa",
    "a://b@",
]


@pytest.mark.parametrize("unit", _HOSTILE_UNITS)
def test_pattern_passes_are_linear(unit: str) -> None:
    hostile = unit * (200_000 // len(unit))
    for pattern in (_JWT_RE, _BEARER_RE, _LONG_HEX_RE, _GH_PAT_RE, _VAULT_TOKEN_RE):
        start = time.perf_counter()
        pattern.sub("x", hostile)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.5, f"{pattern.pattern!r} took {elapsed:.2f}s on {unit!r}"


def test_hostile_run_ending_in_a_real_jwt_is_linear_and_redacted() -> None:
    hostile = "-eyJ" * 50_000 + "." + _JWT.split(".", 1)[1]
    start = time.perf_counter()
    out = _redact_string(hostile)
    assert time.perf_counter() - start < 0.5
    assert "<redacted-jwt>" in out


def test_redact_string_is_linear_on_the_reported_shape() -> None:
    start = time.perf_counter()
    _redact_string("-eyJ" * 50_000)
    assert time.perf_counter() - start < 0.5


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (_JWT, "<redacted-jwt>"),
        (f"Authorization: {_JWT}", "Authorization: <redacted-jwt>"),
        (f"token={_JWT};", "token=<redacted-jwt>;"),
        # After a hyphen, as the old \b allowed: a hyphenated prefix is kept.
        (f"cache-{_JWT}", "cache-<redacted-jwt>"),
        (f"a-b-{_JWT} tail", "a-b-<redacted-jwt> tail"),
        (f"x.{_JWT}", "x.<redacted-jwt>"),
        (f"({_JWT})", "(<redacted-jwt>)"),
        (f"{_JWT} {_JWT}", "<redacted-jwt> <redacted-jwt>"),
        # Not a token: glued to a word, or segments too short.
        (f"abc{_JWT}", f"abc{_JWT}"),
        ("eyJabc.defghijklmn.opqrstuvwx", "eyJabc.defghijklmn.opqrstuvwx"),
    ],
)
def test_jwt_redaction_keeps_its_matches(text: str, expected: str) -> None:
    assert _redact_string(text) == expected


def test_jwt_in_a_later_segment_is_found_after_an_earlier_long_one() -> None:
    """A run whose first segment is long but holds no token must not hide a token after it."""
    text = "a" * 20 + "." + _JWT
    assert _redact_string(text) == "a" * 20 + ".<redacted-jwt>"


def test_truncated_argument_holds_no_unredacted_tail() -> None:
    value = "x" * 490 + " " + _JWT
    out = _sanitize_value(value)
    assert "eyJhbGci" not in out
    assert "c2lnbmF0" not in out


# ── a rendered audit line stays valid JSON ───────────────────────────────


class _Module:
    def __init__(self, agent_ctx: AgentContext) -> None:
        self.agent_ctx = agent_ctx


def _log_tool_call(agent_ctx: AgentContext, path: pathlib.Path, **kwargs: object) -> list[str]:
    import asyncio

    async def _tool(self: _Module, **kw: object) -> str:
        return "ok"

    _tool.__name__ = "probe_tool"
    saved_structlog = structlog.get_config()
    root = logging.getLogger()
    saved_root_handlers = list(root.handlers)
    audit_logger = logging.getLogger("audit")
    before = {id(h) for h in audit_logger.handlers}
    try:
        configure_audit(log_args=True)
        configure_logging(audit_log=str(path))
        asyncio.run(audited("probe_module_probe_tool")(_tool)(_Module(agent_ctx), **kwargs))
    finally:
        structlog.configure(**saved_structlog)
        root.handlers[:] = saved_root_handlers
        for h in list(audit_logger.handlers):
            if id(h) not in before:
                audit_logger.removeHandler(h)
                h.close()
    return path.read_text().splitlines()


@pytest.mark.parametrize("sep", ["\n", "\t", "\u00a0", "\r", "\u2028", "\x0b"])
@pytest.mark.parametrize(
    "template",
    [
        "see https://example.com/docs{sep}bob@example.com",
        "see https://github.com/o/r{sep}@reviewer",
        "https://h/a?b{sep}@x",
        "https://h/a#frag{sep}@x",
    ],
)
def test_every_audit_line_parses_after_redaction(
    agent_ctx: AgentContext, tmp_path: pathlib.Path, template: str, sep: str
) -> None:
    body = template.format(sep=sep)
    lines = _log_tool_call(agent_ctx, tmp_path / "audit.jsonl", title="t", body=body)
    assert lines, "nothing was logged, so the test proves nothing"
    records = [json.loads(line) for line in lines]
    call = next(r for r in records if r.get("event") == "tool_call")
    assert call["args"]["title"] == "t"
    assert "body" in call["args"]


@pytest.mark.parametrize("sep", ["\n", "\t", "\u00a0"])
def test_userinfo_after_an_escaped_separator_is_still_redacted(
    agent_ctx: AgentContext, tmp_path: pathlib.Path, sep: str
) -> None:
    body = f"first line{sep}{_USERINFO_URL}{sep}last"
    lines = _log_tool_call(agent_ctx, tmp_path / "audit.jsonl", body=body)
    text = "\n".join(lines)
    assert "tool_call" in text
    assert _PW not in text
    for line in lines:
        json.loads(line)


def test_structlog_event_text_is_still_pattern_redacted(tmp_path: pathlib.Path) -> None:
    """The event string is exempt from key redaction, not from the pattern and value passes."""
    ops_log = tmp_path / "ops.jsonl"
    saved_structlog = structlog.get_config()
    root = logging.getLogger()
    saved_root_handlers = list(root.handlers)
    ops_logger = logging.getLogger("ops")
    before = {id(h) for h in ops_logger.handlers}
    try:
        configure_logging(ops_log=str(ops_log))
        get_ops_logger().info(f"leaked {_JWT} and {_USERINFO_URL}")
    finally:
        structlog.configure(**saved_structlog)
        root.handlers[:] = saved_root_handlers
        for h in list(ops_logger.handlers):
            if id(h) not in before:
                ops_logger.removeHandler(h)
                h.close()
    text = ops_log.read_text()
    assert "leaked" in text
    assert "eyJhbGci" not in text
    assert _PW not in text
    for line in text.splitlines():
        json.loads(line)


def test_unstructured_stdlib_record_still_gets_the_full_pass() -> None:
    from scoped_mcp.audit import _redact_record

    record = logging.LogRecord("x", logging.INFO, __file__, 1, f"plain {_JWT}", (), None)
    _redact_record(record)
    assert "<redacted-jwt>" in record.getMessage()


def test_a_str_subclass_from_elsewhere_is_not_exempt() -> None:
    """Only lines rendered by scoped-mcp's own processor chain skip the record pass."""
    from scoped_mcp.audit import _redact_record

    class _Other(str):
        pass

    record = logging.LogRecord("x", logging.INFO, __file__, 1, _Other(f"x {_JWT}"), (), None)
    _redact_record(record)
    assert "<redacted-jwt>" in record.getMessage()


# ── key names in any case style ──────────────────────────────────────────

_SENSITIVE_NAMES = [
    "X-Api-Key",
    "x-api-key",
    "accessToken",
    "AccessToken",
    "clientSecret",
    "privateKey",
    "authToken",
    "Private-Token",
    "passphrase",
    "BORG_PASSPHRASE",
    "FOO_PASSWD",
    "FOO_APIKEY",
    "apiKey",
    "refreshToken",
    "x.api.key",
    "OAuthToken",
    "HTTPAuthToken",
    # still matched, as before
    "api_token",
    "DB_PASSWORD",
    "token",
    "Authorization",
    # mixed case that the camelCase split alone would break up
    "SERVICE_TOken",
    "DB_PaSSWORD",
    "MY_SECret",
]

_PLAIN_NAMES = [
    "token_count",
    "max_tokens",
    "maxTokens",
    "keyboard",
    "monkey",
    "passage",
    "author",
    "authorName",
    "secretary",
    "tokenizer",
    "keys",
    "title",
    "body",
]


@pytest.mark.parametrize("name", _SENSITIVE_NAMES)
def test_sensitive_names_match_in_any_case_style(name: str) -> None:
    assert _key_looks_sensitive(name)


@pytest.mark.parametrize(
    "name",
    [
        "PGPASSWORD",
        "pgpassword",
        "MYSQLPASSWD",
        "requirepass",
        "REDIS_REQUIREPASS",
        "redisRequirepass",
        "pass",
        "PASS",
        "masterauth",
    ],
)
def test_glued_password_names_match(name: str) -> None:
    assert _key_looks_sensitive(name)
    assert _sanitize_value({name: "plainvalue123"}) == {name: "<redacted>"}


@pytest.mark.parametrize("name", ["pwd", "PWD", "bypass", "BYPASS", "compass", "passage"])
def test_bare_pwd_and_pass_endings_do_not_match(name: str) -> None:
    assert not _key_looks_sensitive(name)


def test_glued_password_env_value_is_redacted_by_value() -> None:
    configure_value_redaction(environ={"PGPASSWORD": "shapeless-value-77"})
    assert _redact_string("got shapeless-value-77 back") == "got <redacted-value:PGPASSWORD> back"


@pytest.mark.parametrize("name", _PLAIN_NAMES)
def test_plain_names_do_not_match(name: str) -> None:
    assert not _key_looks_sensitive(name)


def test_nested_header_style_key_is_redacted() -> None:
    out = _sanitize_value({"headers": {"X-Api-Key": "plainvalue123", "Accept": "json"}})
    assert out == {"headers": {"X-Api-Key": "<redacted>", "Accept": "json"}}


def test_camel_case_argument_is_redacted() -> None:
    assert _sanitize_value({"accessToken": "plainvalue123"}) == {"accessToken": "<redacted>"}


@pytest.mark.parametrize("name", ["BORG_PASSPHRASE", "FOO_PASSWD", "FOO_APIKEY", "clientSecret"])
def test_env_value_under_a_widened_name_is_redacted_by_value(name: str) -> None:
    configure_value_redaction(environ={name: "shapeless-value-77"})
    assert _redact_string("got shapeless-value-77 back") == f"got <redacted-value:{name}> back"


# ── a bool is never hidden ───────────────────────────────────────────────────


@pytest.mark.parametrize("name", ["skipAuth", "noAuth", "requireAuth", "byPass", "useApiKey"])
def test_bool_under_a_secret_looking_name_is_kept(name: str) -> None:
    assert _key_looks_sensitive(name), "the name does not look sensitive: the test proves nothing"
    assert _sanitize_value({name: True}) == {name: True}
    assert _sanitize_value({name: "on"}) == {name: "<redacted>"}


def test_hitl_approver_shows_a_bool_toggle() -> None:
    from scoped_mcp.hitl_approver import _display_value

    shown = _display_value({"skipAuth": True, "apiKey": "plainvalue123"})
    assert shown["skipAuth"] is True
    assert "plainvalue123" not in json.dumps(shown)


# A numeric PIN under a secret-looking name stays hidden: only bool is exempt.
@pytest.mark.parametrize("value", [482913, 4829.13])
@pytest.mark.parametrize("name", ["apiKey", "PASSWORD"])
def test_number_under_a_secret_looking_name_is_still_hidden(name: str, value: float) -> None:
    from scoped_mcp.hitl_approver import _display_value

    assert _key_looks_sensitive(name), "the name does not look sensitive: the test proves nothing"
    assert _sanitize_value({name: value}) == {name: "<redacted>"}
    shown = _display_value({name: value})
    assert shown[name] != value
    assert str(value) not in json.dumps(shown)


# ── a credential-shaped top-level key is redacted through configure_logging ──


def test_top_level_key_name_is_redacted_in_the_rendered_line(tmp_path: pathlib.Path) -> None:
    ops_log = tmp_path / "ops.jsonl"
    saved_structlog = structlog.get_config()
    root = logging.getLogger()
    saved_root_handlers = list(root.handlers)
    ops_logger = logging.getLogger("ops")
    before = {id(h) for h in ops_logger.handlers}
    try:
        configure_logging(ops_log=str(ops_log))
        get_ops_logger().info("probe", **{_JWT: "v"})
    finally:
        structlog.configure(**saved_structlog)
        root.handlers[:] = saved_root_handlers
        for h in list(ops_logger.handlers):
            if id(h) not in before:
                ops_logger.removeHandler(h)
                h.close()
    text = ops_log.read_text()
    assert "probe" in text, "nothing was logged, so the test proves nothing"
    assert "eyJhbGci" not in text
    for line in text.splitlines():
        json.loads(line)


# ── add_redaction_values merges into the set; it never replaces it ───────────
# Mutation `names = {}` survived: no test called add_redaction_values on a non-empty set.


def test_add_redaction_values_keeps_env_manifest_and_vault_values() -> None:
    from scoped_mcp.audit import _redact_string, add_redaction_values, configure_value_redaction

    env_secret = "re-T6yU8iO0pA2sD4fG"  # gitleaks:allow
    manifest_secret = "rm-H1jK3lZ5xC7vB9nM"  # gitleaks:allow
    vault_secret = "rv-Q2wE4rT6yU8iO0pA"  # gitleaks:allow
    module_secret = "rc-Z9xC7vB5nM3lK1jH"  # gitleaks:allow
    try:
        configure_value_redaction(
            ["MANIFEST_REFERENCED"],
            environ={"FOO_TOKEN": env_secret, "MANIFEST_REFERENCED": manifest_secret},
            extra_values={"vault:some_key": vault_secret},
        )
        add_redaction_values({"credential:module_key": module_secret})
        for secret in (env_secret, manifest_secret, vault_secret, module_secret):
            assert secret not in _redact_string(f"x {secret} y"), secret
    finally:
        configure_value_redaction(environ={})


# ── header-family and bare credential key names (#1759) ──────────────────
# Proxy-Authorization and Set-Cookie normalised correctly but were neither exact keys
# nor suffix matches, and bare `auth` / `credentials` were not keys at all. A `Basic
# <b64>` value matches no value pattern, so the key was the only guard. Each name is
# checked in header, camelCase and snake_case form.

_HEADER_FAMILY_NAMES = [
    "Proxy-Authorization",
    "proxyAuthorization",
    "proxy_authorization",
    "X-Forwarded-Authorization",
    "Set-Cookie",
    "setCookie",
    "set_cookie",
    "X-Session-Cookie",
    "credentials",
    "Credentials",
    "CREDENTIALS",
    "credential",
    "auth",
    "Auth",
    "AUTH",
    "cookies",
    "Cookies",
    "X-Auth-Token",
    "x_auth_token",
]

# Near misses the widening must not catch: measured, not assumed.
_HEADER_FAMILY_PLAIN = [
    "author",
    "authority",
    "authorName",
    "authored_by",
    "authorization_required",
    "authUrl",
    "auth_url",
    "auth_mode",
    "authenticated",
    "oauth",
    "cookie_policy",
    "cookiePolicy",
    "cookie_jar_path",
    "credentials_path",
    "credentialsFile",
    "credential_source",
]


@pytest.mark.parametrize("name", _HEADER_FAMILY_NAMES)
def test_header_family_and_bare_credential_names_are_sensitive(name: str) -> None:
    basic = "Basic dXNlcjpodW50ZXIyLXBsYWlu"  # gitleaks:allow
    assert _key_looks_sensitive(name)
    assert _sanitize_value({name: basic}) == {name: "<redacted>"}


@pytest.mark.parametrize("name", _HEADER_FAMILY_PLAIN)
def test_header_family_near_misses_stay_plain(name: str) -> None:
    assert not _key_looks_sensitive(name)
    assert _sanitize_value({name: "plain-value-42"}) == {name: "plain-value-42"}


def test_header_family_names_select_env_values_for_redaction() -> None:
    """The same predicate picks env values for the by-value set."""
    from scoped_mcp.audit import _name_holds_secret

    for name in ("PROXY_AUTHORIZATION", "UPSTREAM_SET_COOKIE", "AUTH", "CREDENTIALS"):
        assert _name_holds_secret(name), name
    for name in ("AUTHOR", "COOKIE_POLICY", "CREDENTIALS_PATH", "AUTH_URL"):
        assert not _name_holds_secret(name), name

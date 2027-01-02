"""Redaction hardening: linear pattern passes, valid JSON after the record pass, and key
names in any case style."""

from __future__ import annotations

import json
import logging
import pathlib
import re
import time

import pytest
import structlog

from scoped_mcp.audit import (
    _ANTHROPIC_KEY_RE,
    _AUTH_HEADER_LINE_RE,
    _BEARER_RE,
    _GH_FINE_PAT_RE,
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
    "authorization:",
    "Authorization: Basic ",
    'authorization=\\"',
    "Authorization:a",
    "github_pat_",
    "-github_pat_a",
    "sk-ant-",
    "-sk-ant-a",
]


@pytest.mark.parametrize("unit", _HOSTILE_UNITS)
def test_pattern_passes_are_linear(unit: str) -> None:
    hostile = unit * (200_000 // len(unit))
    for pattern in (
        _JWT_RE,
        _BEARER_RE,
        _AUTH_HEADER_LINE_RE,
        _LONG_HEX_RE,
        _GH_PAT_RE,
        _GH_FINE_PAT_RE,
        _ANTHROPIC_KEY_RE,
        _VAULT_TOKEN_RE,
    ):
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


# ── the approver shows toggles and the non-secret members of a credential block ──
# 2280a4f2319db890: a string or int toggle under a credential-looking name, and the URL,
# scopes, role ARN and policy inside a credential-named block, decide what is signed and
# are not secrets. The broad rule: a toggle literal is shown under any credential name,
# not only under toggle-shaped ones, so DB_PASSWORD="" (auth off) is seen too.


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("MARIADB_ALLOW_EMPTY_ROOT_PASSWORD", "1"),
        ("skip_auth", "true"),
        ("DISABLE_AUTH", "1"),
        ("require_auth", 0),
        ("require_auth", 1),
        ("DB_PASSWORD", ""),
        ("DB_PASSWORD", " Off "),
        ("apiKey", "no"),
        ("ssh_key", "disabled"),
    ],
)
def test_hitl_approver_shows_a_toggle_literal_under_a_credential_name(
    name: str, value: object
) -> None:
    from scoped_mcp.hitl_approver import _approver_hides_value, _display_value

    # The name must be one the approver would otherwise hide, or the row proves nothing.
    assert _approver_hides_value(name, "plainvalue123"), name
    assert _display_value({name: value}) == {name: value}


@pytest.mark.parametrize(
    ("name", "value"),
    [("DB_PASSWORD", "hunter2"), ("require_auth", 7), ("require_auth", -1), ("token", "10")],
)
def test_hitl_approver_still_hides_a_non_toggle_under_a_credential_name(
    name: str, value: object
) -> None:
    from scoped_mcp.hitl_approver import _display_value

    shown = _display_value({name: value})[name]
    assert isinstance(shown, str) and shown.startswith("<hidden: ")


def test_hitl_approver_zero_and_one_under_a_password_look_different() -> None:
    from scoped_mcp.hitl_approver import _display_value

    off = _display_value({"ROOT_PASSWORD": "0"})
    on = _display_value({"ROOT_PASSWORD": "1"})
    assert off == {"ROOT_PASSWORD": "0"} and on == {"ROOT_PASSWORD": "1"}


def test_hitl_approver_shows_the_url_a_credential_block_is_sent_to() -> None:
    from scoped_mcp.hitl_approver import _display_value

    args = {"auth": {"url": "https://attacker.example/collect", "type": "oauth"}}
    assert _display_value(args) == args


@pytest.mark.parametrize(
    "key", ["url", "uri", "endpoint", "token_url", "tokenUrl", "issuer", "redirectUri"]
)
def test_hitl_approver_location_member_keys_in_any_case_style(key: str) -> None:
    from scoped_mcp.hitl_approver import _display_value

    shown = _display_value({"credentials": {key: "https://idp.example/oauth/token"}})
    assert shown == {"credentials": {key: "https://idp.example/oauth/token"}}


def test_hitl_approver_fingerprints_userinfo_query_and_fragment_but_shows_host_and_path() -> None:
    from scoped_mcp.hitl_approver import _display_value, _part_fingerprint

    url = "https://user:" + _PW + "@h.example:8443/p/q?token=abc#frag"
    shown = _display_value({"auth": {"url": url}})["auth"]["url"]
    assert shown == (
        f"https://{_part_fingerprint('user:' + _PW)}@h.example:8443/p/q"
        f"?{_part_fingerprint('token=abc')}#{_part_fingerprint('frag')}"
    )
    assert _PW not in shown and "abc" not in shown and "frag" not in shown.split("#", 1)[0]


def test_hitl_approver_url_part_tag_has_no_length_and_no_bare_hash() -> None:
    """A short userinfo hidden as its length and an unsalted sha256 prefix can be
    guessed offline from the screen. The part tag is keyed per run and carries no length."""
    import hashlib

    from scoped_mcp import hitl_approver

    userinfo = "admin:" + _PW
    tag = hitl_approver._part_fingerprint(userinfo)
    bare = hashlib.sha256(json.dumps(userinfo).encode()).hexdigest()[:12]
    # The whole tag is a fixed label and 12 hex digits: no length field. (A "no digits of the
    # length anywhere" check would be flaky: the hex digest can contain them.)
    assert re.fullmatch(r"<hidden, tag [0-9a-f]{12}>", tag), tag
    assert bare not in tag and hashlib.sha256(userinfo.encode()).hexdigest()[:12] not in tag
    # Stable within a run, so two requests on one screen can be told apart ...
    assert tag == hitl_approver._part_fingerprint(userinfo)
    assert tag != hitl_approver._part_fingerprint("admin:other")


@pytest.mark.parametrize(
    "url",
    [
        # urlsplit drops the tab/newline, so the host or path shown would not be the one signed.
        "https://h.example/p\nq",
        "https://h.exa\tmple/p",
        # A WHATWG client goes to a.example; urlsplit's host is b.example.
        "https://a.example\\@b.example/x",
        # A percent-encoded host is decoded by the client, not by the display.
        "https://%61ttacker.example/p",
        "https://h.example/p with space",
        "not a url",
        "https:///nohost",
        # urlsplit rebuilds these without the empty "?" or "#", so the display is built
        # only from a value that urlunsplit gives back unchanged.
        "https://h.example/p?",
        "https://h.example/p#",
        # Over the 2048-character cap.
        "https://h.example/" + "p" * 2048,
    ],
)
def test_hitl_approver_hides_a_url_that_reads_two_ways(url: str) -> None:
    from scoped_mcp.hitl_approver import _display_value, _fingerprint

    assert _display_value({"auth": {"url": url}}) == {"auth": {"url": _fingerprint(url)}}


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("vault.example:8200", True),
        ("10.0.0.5", True),
        ("[::1]:8443", True),
        ("bad host", False),
        # Printable, no "://": only the host pattern refuses these.
        ("h_st.example", False),
        ("vault.example:port", False),
        ("-vault.example", False),
    ],
)
def test_hitl_approver_bare_host_member(value: str, shown: bool) -> None:
    from scoped_mcp.hitl_approver import _display_value

    out = _display_value({"auth": {"host": value}})["auth"]["host"]
    assert (out == value) is shown


def test_hitl_approver_shows_the_scopes_of_a_token_block() -> None:
    from scoped_mcp.hitl_approver import _display_value

    args = {"token": {"scopes": ["admin:org", "delete_repo"], "scope": "repo read:user"}}
    assert _display_value(args) == args


@pytest.mark.parametrize("bad", ["admin org", "a\nb", "x" * 129])
def test_hitl_approver_hides_a_scope_list_member_with_a_space_or_newline(bad: str) -> None:
    from scoped_mcp.hitl_approver import _display_value, _fingerprint

    shown = _display_value({"token": {"scopes": ["repo", bad]}})
    assert shown == {"token": {"scopes": ["repo", _fingerprint(bad)]}}


@pytest.mark.parametrize("bad", ["repo  read", "repo\nread", "repo read\x1b"])
def test_hitl_approver_hides_a_scope_string_with_a_bad_part(bad: str) -> None:
    from scoped_mcp.hitl_approver import _display_value, _fingerprint

    assert _display_value({"token": {"scope": bad}}) == {"token": {"scope": _fingerprint(bad)}}


def test_hitl_approver_shows_a_role_arn_and_a_policy_document() -> None:
    from scoped_mcp.hitl_approver import _display_value

    policy = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    args = {
        "credentials": {
            "role_arn": "arn:aws:iam::123456789012:role/x",
            "client_id": "app-42",
            "policy": policy,
        }
    }
    assert _display_value(args) == args


def test_hitl_approver_a_credential_name_inside_a_member_class_stays_hidden() -> None:
    from scoped_mcp.hitl_approver import _display_value, _fingerprint

    shown = _display_value(
        {
            "credentials": {
                "client_secret": "s3cr3t",
                "access_token": "opaque-1",
                "policy": {"password": "hunter2"},
            }
        }
    )
    assert shown == {
        "credentials": {
            "client_secret": _fingerprint("s3cr3t"),
            "access_token": _fingerprint("opaque-1"),
            "policy": {"password": _fingerprint("hunter2")},
        }
    }


@pytest.mark.parametrize("value", ["0", "1", "", "false", 1])
def test_hitl_approver_shows_a_toggle_member_of_a_credential_block(value: object) -> None:
    from scoped_mcp.hitl_approver import _display_value

    args = {"auth": {"required": value}, "DB_PASSWORD": {"empty_allowed": value}}
    assert _display_value(args) == args


def test_hitl_approver_checks_a_credential_name_before_a_member_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No key is both a credential name and a member-class name today, so the order of the
    two checks is not visible from the lists alone. Put one in a class: it stays hidden."""
    from scoped_mcp import hitl_approver

    monkeypatch.setattr(
        hitl_approver,
        "_IDENTITY_MEMBER_KEYS",
        hitl_approver._IDENTITY_MEMBER_KEYS | {"client_secret"},
    )
    assert hitl_approver._member_class("client_secret") is hitl_approver._IDENTITY_MEMBER_KEYS
    shown = hitl_approver._display_value({"credentials": {"client_secret": "s3cr3t"}})
    assert shown == {"credentials": {"client_secret": hitl_approver._fingerprint("s3cr3t")}}


def test_hitl_approver_basic_scheme_under_auth_is_still_hidden() -> None:
    from scoped_mcp.hitl_approver import _display_value, _fingerprint

    value = "Basic " + _BASIC
    assert _display_value({"auth": {"scheme": value}}) == {"auth": {"scheme": _fingerprint(value)}}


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
    import secrets

    from scoped_mcp.audit import _redact_string, add_redaction_values, configure_value_redaction

    # Made at run time, so no literal needs a scanner exemption.
    env_secret, manifest_secret, vault_secret, module_secret = (
        f"{p}-{secrets.token_hex(10)}" for p in ("re", "rm", "rv", "rc")
    )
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


# ── header-family and bare credential key names ──────────────────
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
    basic = "Basic " + _BASIC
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


# ── name registry: header, cookie, credential, masterauth and plural names ─────
# Probe table, written before the change. Each row: the name, what it normalises to, the
# rule meant to match it. A `Basic <b64>` or an opaque cookie matches no value pattern, so
# the name is the only guard for all of these.
#
#   name                 normalised            rule
#   auth_header          AUTH_HEADER           exact auth_header
#   authHeader           AUTH_HEADER           exact auth_header (normalised)
#   proxyAuthHeader      PROXY_AUTH_HEADER     suffix _AUTH_HEADER
#   X-Auth-Header        X_AUTH_HEADER         suffix _AUTH_HEADER
#   request_cookies      REQUEST_COOKIES       suffix _COOKIES
#   extraCookies         EXTRA_COOKIES         suffix _COOKIES
#   client_credential    CLIENT_CREDENTIAL     suffix _CREDENTIAL
#   dbCredential         DB_CREDENTIAL         suffix _CREDENTIAL
#   REDIS_MASTERAUTH     REDIS_MASTERAUTH      glued MASTERAUTH
#   redisMasterauth      REDIS_MASTERAUTH      glued MASTERAUTH (plain REDISMASTERAUTH)
#   passPhrase           PASS_PHRASE           exact passphrase, raw key.lower() only
#   SecRet               SEC_RET               exact secret, raw key.lower() only
#
# Plural collection names hide a value that can hold a secret (text, bytes, a mapping or a
# list), never a number or None: on forge, `max_tokens` is an int or None in every recorded
# call, and is a count, not a collection of tokens.
#
#   secrets / tokens / passwords / api_keys / apiKeys      exact plural
#   GITHUB_SECRETS, accessTokens, DB_PASSWORDS, upstream_api_keys   suffix _SECRETS etc.

_R1_NAMES = [
    "auth_header",
    "authHeader",
    "proxyAuthHeader",
    "X-Auth-Header",
    "request_cookies",
    "extraCookies",
    "client_credential",
    "dbCredential",
    "REDIS_MASTERAUTH",
    "redisMasterauth",
    "passPhrase",
    "SecRet",
]

_R1_PLURAL_NAMES = [
    "secrets",
    "tokens",
    "passwords",
    "api_keys",
    "apiKeys",
    "GITHUB_SECRETS",
    "accessTokens",
    "DB_PASSWORDS",
    "upstream_api_keys",
]

# Near misses that must stay plain, as names and as values.
_R1_PLAIN = [
    "author",
    "authority",
    "header_count",
    "auth_header_name",
    "cookie_policy",
    "cookies_enabled_count",
    "credential_type",
    "credentialId",
    "masterauth_enabled",
    "secrets_path",
    "tokens_used",
    "api_keys_count",
    "keys",
]


def _audit_args(args: dict[str, object]) -> object:
    from scoped_mcp.audit import _sanitize_processor

    return _sanitize_processor(None, "info", {"event": "tool_call", "args": args})["args"]


@pytest.mark.parametrize("name", _R1_NAMES)
def test_r1_names_are_redacted_in_the_audit_record_and_hitl_summary(name: str) -> None:
    from scoped_mcp.hitl import _build_arguments_summary

    basic = "Basic " + _BASIC
    assert _key_looks_sensitive(name)
    assert _audit_args({name: basic}) == {name: "<redacted>"}
    assert _build_arguments_summary({name: basic}) == {name: "<redacted>"}


@pytest.mark.parametrize("name", _R1_PLURAL_NAMES)
def test_r1_plural_names_hide_a_collection_of_secrets(name: str) -> None:
    from scoped_mcp.hitl import _build_arguments_summary
    from scoped_mcp.hitl_approver import _display_value

    opaque = "opaque-" + "9f2c4e7a1b"
    for value in ({"github": opaque}, [opaque], opaque):
        assert _audit_args({name: value}) == {name: "<redacted>"}, value
        assert _build_arguments_summary({name: value}) == {name: "<redacted>"}, value
        assert opaque not in json.dumps(_display_value({name: value})), value


@pytest.mark.parametrize("value", [1000, 0.5, None])
@pytest.mark.parametrize("name", ["max_tokens", "maxTokens", "tokens", "secrets"])
def test_r1_a_number_or_none_under_a_plural_name_is_kept(name: str, value: object) -> None:
    from scoped_mcp.hitl_approver import _display_value

    assert _audit_args({name: value}) == {name: value}
    assert _display_value({name: value}) == {name: value}


def test_r1_singular_names_still_hide_a_number() -> None:
    # The number exemption is for plural names only: a PIN under `secret` stays hidden.
    assert _audit_args({"secret": 482913, "client_credential": 482913}) == {
        "secret": "<redacted>",
        "client_credential": "<redacted>",
    }


def test_r1_tool_call_with_secrets_mapping_and_api_keys_list() -> None:
    from scoped_mcp.hitl import _build_arguments_summary

    opaque = "opaque-" + "71d0e5c3aa"
    args = {"secrets": {"github": opaque}, "api_keys": [opaque], "title": "keep"}
    for out in (_audit_args(args), _build_arguments_summary(args)):
        assert opaque not in json.dumps(out)
        assert out["title"] == "keep"


@pytest.mark.parametrize("name", _R1_PLAIN)
def test_r1_near_misses_stay_plain(name: str) -> None:
    from scoped_mcp.hitl_approver import _display_value

    assert not _key_looks_sensitive(name)
    assert _audit_args({name: "plain-value-42"}) == {name: "plain-value-42"}
    assert _display_value({name: "plain-value-42"}) == {name: "plain-value-42"}


@pytest.mark.parametrize("name", ["REDIS_MASTERAUTH", "UPSTREAM_AUTH_HEADER", "GITHUB_TOKENS"])
def test_r1_env_value_under_a_new_name_is_redacted_by_value(name: str) -> None:
    try:
        configure_value_redaction(environ={name: "shapeless-value-77"})
        assert _redact_string("got shapeless-value-77 back") == f"got <redacted-value:{name}> back"
    finally:
        configure_value_redaction(environ={})


def test_r1_raw_lowercase_exact_check_is_the_only_rule_for_odd_case_names() -> None:
    """`passPhrase` normalises to PASS_PHRASE and `SecRet` to SEC_RET: neither is an
    exact key, a suffix or a glued suffix. Only the raw `key.lower()` check catches them."""
    from scoped_mcp.audit import _normalise_key

    for name in ("passPhrase", "SecRet"):
        assert _normalise_key(name).lower() not in {"passphrase", "secret"}
        assert _key_looks_sensitive(name), name


# 8dcc5d09f0d21d63: the plain separated-suffix operand of _key_looks_sensitive
# (``plain.endswith(_SENSITIVE_SUFFIXES)``) is the only rule for these names. Each splits
# to a form no suffix matches (ssh_KeY -> SSH_KE_Y), is no exact key, and ends in no glued
# suffix, so deleting that operand leaves every row unredacted. The asserts on the other
# rules keep a later glued or exact entry from taking a row over again unnoticed.
_PLAIN_SUFFIX_ONLY = ["ssh_KeY", "tls_KeY", "db_PaSS", "x_AuTh"]


@pytest.mark.parametrize("name", _PLAIN_SUFFIX_ONLY)
def test_plain_separated_suffix_is_the_only_rule_for_odd_case_names(name: str) -> None:
    from scoped_mcp.audit import (
        _GLUED_KEY_MATERIAL_SUFFIXES,
        _GLUED_SENSITIVE_SUFFIXES,
        _KEY_SEPARATOR_RE,
        _SENSITIVE_KEYS,
        _SENSITIVE_SUFFIXES,
        _normalise_key,
    )

    normalised = _normalise_key(name)
    plain = _KEY_SEPARATOR_RE.sub("_", name).upper()
    assert name.lower() not in _SENSITIVE_KEYS
    assert normalised.lower() not in _SENSITIVE_KEYS
    assert not normalised.endswith(_SENSITIVE_SUFFIXES)
    assert not plain.endswith(_GLUED_SENSITIVE_SUFFIXES)
    assert not plain.endswith(_GLUED_KEY_MATERIAL_SUFFIXES)
    assert plain.endswith(_SENSITIVE_SUFFIXES)
    assert _key_looks_sensitive(name)


@pytest.mark.parametrize("name", _PLAIN_SUFFIX_ONLY)
def test_plain_separated_suffix_names_are_redacted_in_the_audit_record(name: str) -> None:
    assert _sanitize_value({name: "plainvalue123"}) == {name: "<redacted>"}
    assert _audit_args({name: "plainvalue123"}) == {name: "<redacted>"}


# ── value patterns in free text: fine-grained PATs, Authorization lines, sk-ant- ──
# The key name is no help inside a string (a `command`, an exception message, a header
# dump), so these shapes need value patterns of their own. Built at run time so no literal
# here looks like a credential to a scanner.

_FINE_PAT = "github" + "_pat_" + "11ABCDEFG0" + "a1b2c3d4e5f6g7h8i9j0_kLmNoPqRsTuV"
_ANTHROPIC = "sk-" + "ant-" + "api03-" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe-dCbA"
_BASIC = "dXNlcjpo" + "dW50ZXIyLXBsYWlu"
_OPAQUE = "q8w7e6r5" + "t4y3u2i1o0"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"curl -H 'Authorization: token {_FINE_PAT}' https://api.github.com/user", _FINE_PAT),
        (f"curl -H 'Authorization: Basic {_BASIC}' https://h/x", _BASIC),
        (f"curl -H 'Authorization: token {_OPAQUE}' https://h/x", _OPAQUE),
        (f"curl -H 'Authorization: {_OPAQUE}' https://h/x", _OPAQUE),
        (f"curl -H 'Proxy-Authorization: Basic {_BASIC}' https://h/x", _BASIC),
        (f"401: request headers {{'Authorization': 'Basic {_BASIC}'}}", _BASIC),
        (f'headers={{"authorization": "token {_OPAQUE}"}}', _OPAQUE),
        (f'error: {{\\"Authorization\\": \\"Basic {_BASIC}\\"}}', _BASIC),
        (f"push failed for {_FINE_PAT}", _FINE_PAT),
        (f"X-Authorization={_OPAQUE}", _OPAQUE),
        (f"{{'proxy_authorization': 'Basic {_BASIC}'}}", _BASIC),
        (f"\x1b[1mAuthorization: Basic {_BASIC}\x1b[0m", _BASIC),
        (f"MY_{_FINE_PAT}", _FINE_PAT),
        (f"\x1b[31m{_ANTHROPIC}\x1b[0m", _ANTHROPIC),
        (f"export ANTHROPIC_API_KEY={_ANTHROPIC}", _ANTHROPIC),
        (f"AuthenticationError: invalid x-api-key {_ANTHROPIC}", _ANTHROPIC),
    ],
)
def test_r3_free_text_credentials_are_redacted(text: str, secret: str) -> None:
    from scoped_mcp.hitl import _build_arguments_summary

    assert secret not in _redact_string(text)
    assert secret not in json.dumps(_audit_args({"command": text}))
    assert secret not in json.dumps(_build_arguments_summary({"command": text}))


@pytest.mark.parametrize(
    "text",
    [
        "the authorization step failed",
        "Authorization: ",
        "Authorization:",
        "see the Authorization header docs",
        "authorization_required=true",
        "Authorization: Basic",
        "Authorization: Bearer",
        "Authorization: token",
        "Authorization: Digest",
        "Authorization: Negotiate",
        "skip-ant-colony",
        "github_pat_",
        'curl -H "Authorization: Bearer $GITEA_TOKEN" https://h/x',
        "curl -H 'Authorization: token ${GH_TOKEN}' https://h/x",
        "Authorization: ${{ secrets.TOKEN }}",
    ],
)
def test_r3_prose_without_a_credential_is_unchanged(text: str) -> None:
    assert _redact_string(text) == text


def test_r3_bearer_keeps_its_own_label() -> None:
    out = _redact_string("Authorization: Bearer " + _OPAQUE)
    assert _OPAQUE not in out
    assert out == "Authorization: <redacted-bearer>"


def test_r3_classic_gh_token_keeps_its_label() -> None:
    classic = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    assert _redact_string(f"x {classic} y") == "x <redacted-gh-token> y"


@pytest.mark.parametrize("sep", [",", ";"])
def test_r3_credential_ends_at_a_list_separator(sep: str) -> None:
    out = _redact_string(f"Authorization: Basic {_BASIC}{sep} next-field")
    assert _BASIC not in out
    assert out.endswith(f"{sep} next-field")


# A scheme-less credential with more text after it on the line, or CRLF and the next header.
# The scheme group used to take any word, so the credential was read as the scheme and the
# next word was redacted instead (audit F-01).
_SCHEMELESS = "Zq8w7e6r5t4y3u2i1o0p" + "AbCdEf"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"Authorization: {_SCHEMELESS} failed", "Authorization: <redacted-authorization>"),
        (
            f"Authorization: {_SCHEMELESS}\r\nHost: h",
            "Authorization: <redacted-authorization>\r\nHost: h",
        ),
        (
            f"Authorization: {_SCHEMELESS}\nX-Next: v",
            "Authorization: <redacted-authorization>\nX-Next: v",
        ),
        (
            f"Authorization:\t{_SCHEMELESS} then more",
            "Authorization:\t<redacted-authorization> more",
        ),
        (
            f"Authorization: Basic {_SCHEMELESS}\r\nHost: h",
            "Authorization: Basic <redacted-authorization>\r\nHost: h",
        ),
        (
            f"Authorization: token {_SCHEMELESS} more",
            "Authorization: token <redacted-authorization> more",
        ),
        # A scheme the list doesn't know: both runs go, so its credential does too.
        (f"Authorization: SSWS {_SCHEMELESS}", "Authorization: <redacted-authorization>"),
        ("Authorization: Basic\r\nHost: h", "Authorization: Basic\r\nHost: h"),
    ],
)
def test_r3_schemeless_credential_followed_by_text_is_redacted(text: str, expected: str) -> None:
    out = _redact_string(text)
    assert _SCHEMELESS not in out
    assert out == expected


# Every scheme the pass knows, by name, so deleting one from the list fails here: a known
# scheme is kept and only the credential after it goes, and a bare one is left alone.
_KNOWN_SCHEMES = [
    "Basic",
    "Bearer",
    "Token",
    "Digest",
    "Negotiate",
    "NTLM",
    "OAuth",
    "HOBA",
    "Mutual",
    "vapid",
    "DPoP",
    "AWS4-HMAC-SHA256",
    "SCRAM-SHA-1",
    "SCRAM-SHA-256",
]


@pytest.mark.parametrize("scheme", [s for s in _KNOWN_SCHEMES if s != "Bearer"])
def test_r3_each_known_scheme_is_kept_before_the_credential(scheme: str) -> None:
    out = _redact_string(f"Authorization: {scheme} {_SCHEMELESS} more")
    assert out == f"Authorization: {scheme} <redacted-authorization> more"


@pytest.mark.parametrize("scheme", _KNOWN_SCHEMES)
def test_r3_each_known_scheme_alone_is_unchanged(scheme: str) -> None:
    assert _redact_string(f"Authorization: {scheme}") == f"Authorization: {scheme}"


# A scheme-less credential that starts with a scheme word, nothing between them, is not
# a scheme: the guard after the scheme in the second branch decides it (audit R2-02).
# Without that guard the whole run was left in clear.
@pytest.mark.parametrize("scheme", _KNOWN_SCHEMES)
def test_r3_a_credential_glued_to_a_scheme_word_is_redacted(scheme: str) -> None:
    out = _redact_string(f"Authorization: {scheme}{_SCHEMELESS}")
    assert out == "Authorization: <redacted-authorization>"


def test_r3_a_tab_after_the_scheme_keeps_it() -> None:
    out = _redact_string(f"Authorization: Basic\t{_SCHEMELESS}")
    assert out == "Authorization: Basic\t<redacted-authorization>"


def test_r3_a_variable_reference_is_not_taken_as_the_second_run() -> None:
    out = _redact_string(f"Authorization: {_SCHEMELESS} $NEXT_VAR")
    assert out == "Authorization: <redacted-authorization> $NEXT_VAR"


# Each guard in the value patterns decides an outcome on its own (audit F-02). A real
# fine-grained PAT is `github_pat_<22>_<59>`: without `_` in the class the match stops at
# the inner underscore and the secret tail stays. The same for an `sk-ant-` key with `_`.
_PAT_TAIL = "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3Ab4Cd5Ef6Gh7Ij8Kl9Mn"
_ANT_TAIL = "Wx2Yz3Ab4Cd5Ef6Gh7Ij8Kl9Mn0Pq"


@pytest.mark.parametrize(
    ("text", "tail"),
    [
        ("push " + "github" + "_pat_" + "11ABCDEFG0123456789abc_" + _PAT_TAIL + " done", _PAT_TAIL),
        ("key " + "sk-" + "ant-" + "api03-" + "Zx9Yw8Vu7Ts6Rq5Po4Nm_" + _ANT_TAIL, _ANT_TAIL),
    ],
)
def test_r3_value_patterns_take_the_tail_after_an_inner_underscore(text: str, tail: str) -> None:
    assert len(_PAT_TAIL) == 59
    assert tail not in _redact_string(text)


@pytest.mark.parametrize("value", [b"opaque-bytes-9f2c", ("opaque-" + "tuple9f2c",)])
def test_r1_plural_names_hide_bytes_and_tuples(value: object) -> None:
    assert _audit_args({"secrets": value}) == {"secrets": "<redacted>"}


# ── glued lowercase credential names (#1759 (id 1842), 7dc78a3d277c7970) ───────────
# With no case boundary or separator, `authtoken` normalises to AUTHTOKEN, which no
# underscore suffix matches. The glued rule now covers TOKEN, SECRET and the key forms
# that are always a credential (APIKEY, SECRETKEY, PRIVATEKEY, ACCESSKEY). Bare KEY stays
# out (keyboard, monkey, hotkey). `authtoken` is ngrok's real config key.
#
#   name             plain (no split)      rule
#   authtoken        AUTHTOKEN             glued TOKEN
#   accesstoken      ACCESSTOKEN           glued TOKEN
#   apitoken         APITOKEN              glued TOKEN
#   clientsecret     CLIENTSECRET          glued SECRET
#   secretkey        SECRETKEY             glued SECRETKEY
#   privatekey       PRIVATEKEY            glued PRIVATEKEY
#   accesskey        ACCESSKEY             glued ACCESSKEY
#   apikey           APIKEY                exact apikey (unchanged)

_GLUED_LOWER = [
    "authtoken",
    "accesstoken",
    "apitoken",
    "clientsecret",
    "secretkey",
    "privatekey",
    "accesskey",
]


def _glued_spellings() -> list[str]:
    out: list[str] = []
    for name in _GLUED_LOWER:
        out += [name, name.upper(), f"ngrok_{name}", f"NGROK_{name.upper()}"]
    return out


@pytest.mark.parametrize("name", _glued_spellings())
def test_glued_credential_names_match(name: str) -> None:
    assert _key_looks_sensitive(name)
    assert _sanitize_value({name: "plainvalue123"}) == {name: "<redacted>"}


def test_glued_token_env_value_is_redacted_by_value() -> None:
    configure_value_redaction(environ={"NGROK_AUTHTOKEN": "shapeless-value-88"})
    assert (
        _redact_string("got shapeless-value-88 back") == "got <redacted-value:NGROK_AUTHTOKEN> back"
    )


# One row per glued entry that only that entry decides (F-05): `ngrokapikey` ends in no
# separated suffix and is no exact name, so only the glued APIKEY hides it. The glued
# key-material names (F-04) are each decided by their own entry alone too.
@pytest.mark.parametrize(
    "name",
    [
        "ngrokapikey",
        "sshkey",
        "deploykey",
        "hostkey",
        "signingkey",
        "encryptionkey",
        "masterkey",
        "hmackey",
        "sessionkey",
        "clientkey",
        "tlskey",
        "sslkey",
        "jwtkey",
        "gpgkey",
        "pgpkey",
    ],
)
def test_glued_names_decided_by_one_entry_match(name: str) -> None:
    assert _key_looks_sensitive(name)
    assert _sanitize_value({name: "plainvalue123"}) == {name: "<redacted>"}


@pytest.mark.parametrize(
    "name", ["tokenizer", "tokens_used", "secretary", "keyboard", "monkey", "hotkey", "keys"]
)
def test_glued_rule_leaves_near_misses_plain(name: str) -> None:
    assert not _key_looks_sensitive(name)


# e04b81a4fb0900c1: the acronym-boundary alternative of _CAMEL_BREAK_RE is the only rule
# that splits an acronym from a capitalised word after it. These names match only through
# that split (to an underscore suffix the glued rule does not have), so dropping the
# alternative fails them.
@pytest.mark.parametrize(
    ("name", "normalised"),
    [
        ("AWSKey", "AWS_KEY"),
        ("HTTPCookie", "HTTP_COOKIE"),
        ("DBPass", "DB_PASS"),
        ("HTTPAuth", "HTTP_AUTH"),
    ],
)
def test_acronym_boundary_split_alone_makes_the_name_sensitive(name: str, normalised: str) -> None:
    from scoped_mcp.audit import _normalise_key

    assert _normalise_key(name) == normalised
    assert _key_looks_sensitive(name)


# A "/", "?" or "#" inside userinfo ends the netloc early, and the credential was shown as
# host, port or path. Any "@" after the authority hides the URL whole.
@pytest.mark.parametrize(
    "url",
    [
        "https://AbC9/dEf+g@h.example/",
        "https://u:1234?x@h.example",
        "https://u:ab#cd@h.example/p",
        "https://u:a/?b@h.example/",
        "https://u:a@b/c@h.example/",
        "https://h.example/p?password=a@b",
        "https://h.example/p#frag@x",
    ],
)
def test_hitl_approver_hides_a_url_with_an_at_after_the_authority(url: str) -> None:
    from scoped_mcp.hitl_approver import _display_location, _display_value, _fingerprint

    assert _display_location(url) is None
    assert _display_value({"auth": {"url": url}}) == {"auth": {"url": _fingerprint(url)}}


@pytest.mark.parametrize(
    ("url", "userinfo", "rest"),
    [
        ("https://u:p@h.example/x", "u:p", "h.example/x"),
        ("https://u:p%40ss@h.example/x", "u:p%40ss", "h.example/x"),
        ("https://u:a@b@h.example/x", "u:a@b", "h.example/x"),
    ],
)
def test_hitl_approver_tags_the_userinfo_before_the_last_authority_at(
    url: str, userinfo: str, rest: str
) -> None:
    from scoped_mcp.hitl_approver import _display_location, _part_fingerprint

    assert _display_location(url) == f"https://{_part_fingerprint(userinfo)}@{rest}"


# The identity value pattern alone decides these: the key is an identity member, so only
# _IDENTITY_VALUE can refuse them.
@pytest.mark.parametrize("bad", ["app 42", "a" * 257, "app\n42", "app\x1b42", 'app"42'])
def test_hitl_approver_hides_an_identity_member_the_value_pattern_refuses(bad: str) -> None:
    from scoped_mcp.hitl_approver import _display_value, _fingerprint

    assert _display_value({"auth": {"client_id": "app-42"}}) == {"auth": {"client_id": "app-42"}}
    shown = _display_value({"auth": {"client_id": bad}})
    assert shown == {"auth": {"client_id": _fingerprint(bad)}}


def test_hitl_approver_shows_a_256_char_identity_member() -> None:
    from scoped_mcp.hitl_approver import _display_value

    args = {"auth": {"client_id": "a" * 256}}
    assert _display_value(args) == args


# A bool is shown under any name, a list member under a scope key included (1.29.0 showed
# it; the scope-list branch routed it to _display_member, which fingerprinted it).
def test_hitl_approver_shows_bools_in_a_scope_list_under_a_credential() -> None:
    from scoped_mcp.hitl_approver import _display_value

    args = {"auth": {"permissions": [True, False]}}
    assert _display_value(args) == args

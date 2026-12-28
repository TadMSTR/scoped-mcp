"""Structured audit logging for scoped-mcp.

Two log streams:
  - audit: tool calls, scope checks, scope violations
  - ops:   startup, shutdown, module loading, credential resolution

The @audited decorator wraps every tool call for logging. It is applied by
the registry at registration time — module authors do not apply it manually,
and must not suppress or bypass it. @audited does NOT enforce scope; each
module is responsible for calling its own ``scoping.enforce()`` (or an
equivalent allowlist / validation check) inside every tool method. See
``AGENTS.md`` for the module-author enforcement checklist.

Argument sanitization runs as a structlog processor and cannot be bypassed
by module code. Credential values are redacted; large payloads are truncated.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import json
import logging
import logging.handlers
import os
import re
import sys
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog

from .identity import resolve_request_identity

# ── Session ID ───────────────────────────────────────────────────────────────

SESSION_ID: str = str(uuid.uuid4())
"""UUID generated at process start. Injected into every audit record and OTel span.
Enables cross-tool-call reconstruction by session key instead of timestamp ranging."""

# ── Runtime audit configuration ──────────────────────────────────────────────
# Defaults apply until configure_audit() is called from server.py at startup.

_log_args: bool = True
_agent_bus_emit: bool = False
_agent_bus_comms_dir: str | None = None
_response_filter: Any = None  # ResponseFilter instance or None


def configure_audit(
    *,
    log_args: bool = True,
    agent_bus_emit: bool = False,
    agent_bus_comms_dir: str | None = None,
    response_filter: Any = None,
) -> None:
    """Set audit runtime config from the manifest. Call once at server startup."""
    global _log_args, _agent_bus_emit, _agent_bus_comms_dir, _response_filter
    _log_args = log_args
    _agent_bus_emit = agent_bus_emit
    _agent_bus_comms_dir = agent_bus_comms_dir
    _response_filter = response_filter


# ── Agent-bus JSONL emission ─────────────────────────────────────────────────


# Audit, ops and event files are created owner-only, whatever the process umask (PM2's
# is 022). They record tool arguments, so a 0644 file under a traversable dir let any
# local UID read them (vikunja#1075). An existing file keeps its mode: a shared file
# another writer created is not ours to tighten.
_LOG_FILE_MODE = 0o600
_LOG_DIR_MODE = 0o700


def _open_private_append(path: str, **kwargs: Any) -> Any:
    """Open ``path`` for appending, creating it 0600 if it does not exist."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, _LOG_FILE_MODE)
    return open(fd, "a", **kwargs)


def _sync_append_event(log_path: str, line: str) -> None:
    """Sync JSONL append. Runs in an executor to avoid blocking the event loop."""
    with _open_private_append(log_path) as f:
        f.write(line)


async def _emit_agent_bus_event(
    tool_name: str,
    agent_id: str,
    outcome: str,
    elapsed_ms: float,
    session_id: str,
    error: str | None = None,
) -> None:
    """Write a tool.called event to the agent-bus JSONL log. Never raises."""
    if not _agent_bus_comms_dir:
        return
    try:
        logs_dir = Path(_agent_bus_comms_dir).expanduser() / "logs"
        logs_dir.mkdir(mode=_LOG_DIR_MODE, parents=True, exist_ok=True)

        date = datetime.now(UTC).strftime("%Y-%m-%d")
        log_path = str(logs_dir / f"{date}-session.jsonl")

        event = {
            "id": str(uuid.uuid4()),
            "ts": datetime.now(UTC).isoformat(),
            "event": "tool.called",
            "scope": "session",
            "source": agent_id,
            "target": None,
            "artifact_path": None,
            "summary": f"{tool_name} — {outcome} in {elapsed_ms}ms",
            "hostname": os.uname().nodename,
            "metadata": {
                "tool": tool_name,
                "outcome": outcome,
                "latency_ms": elapsed_ms,
                "session_id": session_id,
                "error": error,
            },
        }
        line = json.dumps(event, ensure_ascii=False) + "\n"

        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _sync_append_event, log_path, line)
    except Exception:
        pass  # never let emission errors crash the tool call


# ── OTel session injection ───────────────────────────────────────────────────


def _inject_session_id_to_current_span(session_id: str) -> None:
    """Set scoped_mcp.session on the active OTel span, if one is recording.

    Called at the start of every @audited wrapper so the per-connection session ID
    is stamped on the span created by OtelMiddleware before the tool body runs.
    """
    try:
        from opentelemetry import trace as _otel

        span = _otel.get_current_span()
        if span.is_recording():
            span.set_attribute("scoped_mcp.session", session_id)
    except ImportError:
        pass


# ── Sanitization processor ──────────────────────────────────────────────────

_MAX_ARG_LEN = 500  # characters; longer strings are truncated
_SENSITIVE_SUFFIXES = (
    "_TOKEN",
    "_PASSWORD",
    "_SECRET",
    "_KEY",
    "_CREDENTIALS",
    "_PWD",
    "_PASS",
    "_AUTH",
    "_PASSPHRASE",
    "_PASSWD",
    "_APIKEY",
    "_CREDENTIAL",
    # Header families: Proxy-Authorization, X-Forwarded-Authorization, Set-Cookie,
    # X-Session-Cookie, Proxy-Auth-Header. A `Basic <b64>` value or an opaque cookie
    # matches no value pattern, so the name is the only guard.
    "_AUTHORIZATION",
    "_AUTH_HEADER",
    "_COOKIE",
    "_COOKIES",
)
# Suffixes that also match glued on, with no separator: PGPASSWORD, MYSQLPASSWD,
# REDIS_REQUIREPASS, REDIS_MASTERAUTH, and the all-lowercase names a case split cannot
# break up: authtoken (ngrok's config key), accesstoken, clientsecret, secretkey (#1759
# (id 1842)). Bare PWD/PASS are left out: PWD is usually a working directory, and *PASS
# ends "bypass". An exact "pass" key is in _SENSITIVE_KEYS instead. Bare KEY is left out
# too (keyboard, monkey, hotkey): only the key forms that are always a credential glue on.
# Every name here is a credential, so the HITL approver uses this list as well.
_GLUED_SENSITIVE_SUFFIXES = (
    "PASSWORD",
    "PASSWD",
    "REQUIREPASS",
    "MASTERAUTH",
    "TOKEN",
    "SECRET",
    "APIKEY",
    "SECRETKEY",
    "PRIVATEKEY",
    "ACCESSKEY",
)
# Key-material names glued on, matched like the list above: sshkey, signingkey, hmackey.
# The separated forms (ssh_key, sshKey) already end in _KEY. Not credentials: the HITL
# approver shows one of these when its value is a public key.
_GLUED_KEY_MATERIAL_SUFFIXES = (
    "SSHKEY",
    "DEPLOYKEY",
    "HOSTKEY",
    "SIGNINGKEY",
    "ENCRYPTIONKEY",
    "MASTERKEY",
    "HMACKEY",
    "SESSIONKEY",
    "CLIENTKEY",
    "TLSKEY",
    "SSLKEY",
    "JWTKEY",
    "GPGKEY",
    "PGPKEY",
)
# Plural names for a collection of secrets: `secrets={"github": ...}`, `api_keys=[...]`.
# Kept apart from the names above because they hide only a value that can hold a secret
# (see _key_hides_value): `max_tokens` is a count, and a number under it stays readable.
_COLLECTION_KEYS = frozenset({"secrets", "tokens", "passwords", "api_keys"})
_COLLECTION_SUFFIXES = ("_SECRETS", "_TOKENS", "_PASSWORDS", "_API_KEYS")
_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "auth",
        "auth_header",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "session",
        "bearer",
        "password",
        "passwd",
        "passphrase",
        "pass",
        "requirepass",
        "masterauth",
        "token",
        "secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        # Vault-specific fields
        "lease_id",
        "accessor",
        "secret_id",
        "role_id",
    }
)
# Log-event top-level keys whose value is operational metadata, not user-supplied
# data, and must never be redacted by the key-match pass (e.g. a log record whose
# ``event`` field is literally ``"scope_violation"`` or an arg named ``token``
# labelled via ``key``).
_PRESERVE_KEYS = frozenset({"event", "logger", "level", "timestamp", "status"})

# Pattern-based redaction — applied to every string value regardless of key name.
# Keeps tokens out of logs when they appear embedded in error strings,
# user-supplied URLs, free-form messages, etc.
#
# Every pattern here runs on untrusted text of any length (whole argument values before
# truncation, every stdlib record and traceback), so each must be linear in it.
#
# A JWT starts at a run's start or after a hyphen, as the old ``\b`` allowed. Trying every
# such start and failing at the missing ``.`` rescanned the rest of the run from each one
# ("-eyJ" repeated: quadratic). Instead a match may only begin where a run of
# ``[A-Za-z0-9_-]`` begins, and the lookahead checks the three-segment shape once per run
# before anything else is tried. ``pre`` then walks the run's hyphenated words up to the
# token, and is put back by the replacement. Possessive quantifiers never give back what a
# segment consumed. A match keeps any trailing hyphens of the last segment, where ``\b``
# would have backed off them: over-redaction by a few hyphens.
_JWT_SEGMENT = r"[A-Za-z0-9_-]"
_JWT_RE = re.compile(
    rf"(?<!{_JWT_SEGMENT})"
    rf"(?={_JWT_SEGMENT}{{13,}}+\.{_JWT_SEGMENT}{{10,}}+\.{_JWT_SEGMENT}{{10,}}+)"
    r"(?P<pre>(?:[A-Za-z0-9_]*+-)*?)"
    rf"eyJ{_JWT_SEGMENT}{{10,}}+\.{_JWT_SEGMENT}{{10,}}+\.{_JWT_SEGMENT}{{10,}}+"
)
_BEARER_RE = re.compile(r"(?i)\bbearer\s++[A-Za-z0-9._~+/=-]{8,}+")
_LONG_HEX_RE = re.compile(r"\b[A-Fa-f0-9]{32,}+\b")
_GH_PAT_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}+\b")
# Fine-grained GitHub PATs carry underscores, so there is no trailing \b. These prefixes, and
# the Authorization pass below, have no leading boundary either: `\b` fails after an
# underscore (`proxy_authorization`, `X_github_pat_...`) and after an ANSI colour code
# (`\x1b[1m`), whose final byte is a letter. The prefixes are distinctive enough without one.
_GH_FINE_PAT_RE = re.compile(r"github_pat_[A-Za-z0-9_]{20,}+")
_ANTHROPIC_KEY_RE = re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}+")
# An Authorization (or Proxy-Authorization) header written into text: a curl command
# line, a header dump in an exception. The key-name pass cannot see a header inside a
# string. A word after the colon is taken for the scheme only when it is a known auth
# scheme followed by a space or tab: any word-shaped token would do, and a scheme-less
# credential with more text after it (`Authorization: <token> failed`, or CRLF and the next
# header) would stay while the next word went (audit F-01). Without a known scheme the
# first run goes, and so does a second run on the same line, which may be the credential
# after a scheme this list doesn't know (`SSWS <token>`): over-redaction by a word at
# worst. A scheme word with nothing after it (`Authorization: Basic`) is not taken for the
# credential, nor is a shell or template variable reference (`$TOKEN`,
# `${{ secrets.X }}`), which is most of what forge's audit logs hold here. A quote may be
# backslash-escaped (a JSON header dump inside a string). `<` ends the credential, so a
# value another pass already replaced (`<redacted-bearer>`) is not matched again. No `\b`
# after `authorization`: what may follow it (a quote, a backslash, space, `:` or `=`) is
# never a word character, so a boundary there could not fail.
_AUTH_SCHEMES = (
    r"(?:basic|bearer|token|digest|negotiate|ntlm|oauth|hoba|mutual|vapid|dpop"
    r"|aws4-hmac-sha256|scram-sha-1|scram-sha-256)"
)
_AUTH_CREDENTIAL = r"(?!\$)[^\s\"'\\,;<]++"
_AUTH_HEADER_LINE_RE = re.compile(
    r"(?i)(?P<pre>authorization(?:\\?+[\"'])?+\s*+[:=]\s*+(?:\\?+[\"'])?+)"
    rf"(?:(?P<scheme>{_AUTH_SCHEMES}[ \t]++){_AUTH_CREDENTIAL}"
    rf"|(?!{_AUTH_SCHEMES}(?![^\s\"'\\,;<])){_AUTH_CREDENTIAL}(?:[ \t]++{_AUTH_CREDENTIAL})?+)"
)
# Vault service tokens (new hvs./hvb./hvr. format and legacy s./b./r. format).
# Modern SSTs use base64url, which contains _ and -; \b cannot terminate before _, so
# the modern arm has no trailing \b. The legacy arm covers all three legacy prefixes.
_VAULT_TOKEN_RE = re.compile(r"\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]+|\b[sbr]\.[A-Za-z0-9]{24,}\b")
# URL userinfo (`scheme://user:pass@host`, or a bare token as the user). Anchored on `://`,
# not on the scheme: whatever precedes `://` (`-ihttps`, `9redis`) is irrelevant to where
# the userinfo is, and a scheme-start rule missed `pip -i<url>` (audit F-01).
_WHITESPACE_RE = re.compile(r"\s")
_AUTHORITY_END_RE = re.compile(r"[/?#]")


# ── By-value redaction (vikunja#1075 item 3) ─────────────────────────────────
# The patterns above only catch secrets with a recognisable shape. A Dockhand API token
# or an ntfy topic URL has none, and both reached the audit log verbatim. So the broker
# also redacts the actual secret values it holds: the values in its own environment
# (the launcher sources the agent .env into it) whose names look sensitive, and whatever
# the manifest's ${VAR} references resolved to.
#
# SECURITY: the value set is never logged, nor its size distribution or hashes. Only a
# count goes to ops.

# Shorter values are too likely to occur by chance in ordinary text.
_MIN_REDACT_VALUE_LEN = 12
# Secret by path, so the sensitive-name heuristic cannot see it: the topic is the
# credential (vikunja#1075).
_SECRET_ENV_NAMES = frozenset({"SCOPED_MCP_ALERT_NTFY_URL"})
# Name shapes that hold a secret but are not in _SENSITIVE_SUFFIXES, measured on a live
# broker's env (VAULT_SECRET_ID, VAULT_ROLE_ID, AGENT_REGISTRY_DSN, DOCKHAND_MCP_BEARER,
# RENOVATE_BOT_PAT). For value collection only: widening _SENSITIVE_SUFFIXES would also
# change which tool-argument keys are blanked.
_VALUE_NAME_SUFFIXES = (
    "_SECRET_ID",
    "_ROLE_ID",
    "_DSN",
    "_BEARER",
    "_PAT",
    "_WEBHOOK",
    "_WEBHOOK_URL",
)
_URL_RE = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://")

# (pattern, value -> name). One tuple, rebound in a single assignment, so a concurrent
# reader never pairs a new pattern with the old names (which would raise inside the
# substitution and, in _RedactionFilter, let the record through unredacted).
_value_redaction: tuple[re.Pattern[str], dict[str, str]] | None = None


def _url_has_userinfo(value: str) -> bool:
    if not _URL_RE.match(value):
        return False
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return bool(parts.username or parts.password)


def _name_holds_secret(name: str) -> bool:
    return (
        _key_looks_sensitive(name)
        or _key_names_collection(name)
        or name.upper().endswith(_VALUE_NAME_SUFFIXES)
    )


def _is_redactable_value(value: str) -> bool:
    """False for values that are not secrets and would only redact ordinary text."""
    if len(value) < _MIN_REDACT_VALUE_LEN or value.isdigit():
        return False
    if _URL_RE.match(value):
        # A bare origin (scheme://host[:port][/]) names a service, it does not grant
        # access to one. Userinfo, a query or a path can carry a credential: the ntfy
        # topic URL is secret by its path. Those are kept.
        from urllib.parse import urlsplit

        try:
            parts = urlsplit(value)
        except ValueError:
            return True
        return bool(parts.username or parts.password or parts.query or parts.path.strip("/"))
    return True


def configure_value_redaction(
    extra_names: Iterable[str] = (),
    environ: Mapping[str, str] | None = None,
    extra_values: Mapping[str, str] | None = None,
) -> int:
    """(Re)build the by-value redaction set from the process environment.

    Collects every variable whose name looks sensitive, every URL value carrying
    userinfo (a password in a DSN, whatever the variable is called), the names in
    ``_SECRET_ENV_NAMES``, and ``extra_names`` (the manifest's ${VAR} references,
    whatever they are called).

    ``extra_values`` maps a label to a secret that never passes through the environment:
    the Vault credential bundle, labelled ``vault:<key>``. Every value in it is redacted
    whatever its name, subject to the same "is this a secret at all" filter as the env.
    An env name keeps priority over a label for the same value.

    Rebuilt from scratch on each call, so a caller adding ``extra_values`` passes the
    env and the manifest names again. Returns how many distinct values are redacted, the
    one thing about the set that may be logged.
    """
    env = os.environ if environ is None else environ
    wanted = (
        {n for n, v in env.items() if _name_holds_secret(n) or _url_has_userinfo(v)}
        | _SECRET_ENV_NAMES
        | set(extra_names)
    )
    names: dict[str, str] = {}
    # Sorted so that two names sharing a value always report the same one.
    for name in sorted(wanted):
        _add_redaction_value(names, env.get(name), name)
    for label in sorted(extra_values or {}):
        _add_redaction_value(names, (extra_values or {})[label], label)
    return _compile_value_redaction(names)


def add_redaction_values(values: Mapping[str, str]) -> int:
    """Add secrets resolved after ``configure_value_redaction`` to the current set.

    For the credentials each module is handed (secrets file, env or Vault), which are
    only resolved as modules are built. A value already in the set keeps its label. A
    later ``configure_value_redaction`` rebuilds from scratch and drops these. Returns
    the new count of redacted values.
    """
    current = _value_redaction
    names = dict(current[1]) if current is not None else {}
    for label in sorted(values):
        _add_redaction_value(names, values[label], label)
    return _compile_value_redaction(names)


def _add_redaction_value(names: dict[str, str], value: object, label: str) -> None:
    if not isinstance(value, str) or not value or not _is_redactable_value(value):
        return
    names.setdefault(value, label)
    # The same secret as repr() and JSON escape it (doubled backslashes, escaped
    # quotes, \xNN / \uNNNN). Either form is trivially reversed, so match it too.
    for escaped in (repr(value)[1:-1], json.dumps(value)[1:-1]):
        if escaped != value:
            names.setdefault(escaped, label)


def _compile_value_redaction(names: dict[str, str]) -> int:
    global _value_redaction
    if not names:
        _value_redaction = None
        return 0
    # One compiled alternation, longest value first: at any position the longest secret
    # wins, so a value that contains another is replaced whole.
    alternatives = sorted(names, key=len, reverse=True)
    _value_redaction = (re.compile("|".join(re.escape(v) for v in alternatives)), names)
    return len(names)


def _redact_values(s: str) -> str:
    current = _value_redaction
    if current is None:
        return s
    pattern, names = current
    return pattern.sub(lambda m: f"<redacted-value:{names[m.group(0)]}>", s)


def _redact_url_userinfo(s: str) -> str:
    """Redact the userinfo of every `scheme://` URL in `s`.

    The boundary is decided on the whole run after `://` (to the next whitespace), before
    any query or fragment is trimmed: an unencoded `/`, `?` or `#` inside a password moves
    every delimiter. Userinfo ends at the run's LAST `@`, as urlsplit reads it, so a `p@ss`
    password is covered whole. If the text before that `@` is a clean authority (no `/`, `?`
    or `#`), only the userinfo goes (`scheme://***@host/...`). Otherwise the boundary is
    ambiguous (a password holding `/?#`, or an `@` that is really in a path, query or
    fragment) and the whole run after `://` goes: `scheme://<redacted>`. That over-redacts
    `https://host/@scope/pkg`, deliberately: a log line that loses a path is cheaper than one
    that keeps a password tail.

    A URL is found by its `://`, whatever precedes it, so `-ihttps://u:p@h` and
    `9redis://u:p@h` are covered.

    Not covered, by design: only the text after a `://` is ever redacted, so these keep
    their credential:
    - no `://` at all: a scheme-only form (`unix:/path`), a scheme-relative `//u:p@h`, or a
      scheme-less `u:p@host:5432`;
    - a credential ahead of an embedded `://` in the same run (`//admin:pw://x@host` keeps
      `pw`);
    - a credential whose URL is broken by whitespace.
    By-value redaction still catches a known secret in any of them.

    Linear: each URL's run is scanned once, and the next search starts after it.
    """
    if "@" not in s or "://" not in s:
        return s
    out: list[str] = []
    pos = 0
    search_from = 0
    while (sep := s.find("://", search_from)) != -1:
        start = sep + 3
        ws = _WHITESPACE_RE.search(s, start)
        run_end = ws.start() if ws else len(s)
        search_from = max(run_end, start)
        at = s.rfind("@", start, run_end)
        if at == -1:
            continue
        out.append(s[pos:start])
        if _AUTHORITY_END_RE.search(s, start, at):
            out.append("<redacted>")
            pos = run_end
        else:
            out.append("***")
            pos = at
    out.append(s[pos:])
    return "".join(out)


def _redact_string(s: str) -> str:
    """Apply value-based, then pattern-based, redaction to a single string.

    Values first: a pattern pass could rewrite part of a known secret (a hex run inside
    it, say) and leave the rest unmatched.
    """
    s = _redact_values(s)
    s = _redact_url_userinfo(s)
    s = _JWT_RE.sub(r"\g<pre><redacted-jwt>", s)
    s = _BEARER_RE.sub("<redacted-bearer>", s)
    s = _AUTH_HEADER_LINE_RE.sub(r"\g<pre>\g<scheme><redacted-authorization>", s)
    s = _GH_PAT_RE.sub("<redacted-gh-token>", s)
    s = _GH_FINE_PAT_RE.sub("<redacted-gh-token>", s)
    s = _ANTHROPIC_KEY_RE.sub("<redacted-anthropic-key>", s)
    s = _VAULT_TOKEN_RE.sub("<redacted-vault-token>", s)
    s = _LONG_HEX_RE.sub("<redacted-hex>", s)
    return s


# camelCase word breaks: "accessToken" -> "access_Token", "OAuthToken" -> "O_Auth_Token".
_CAMEL_BREAK_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_KEY_SEPARATOR_RE = re.compile(r"[-.\s]+")


def _normalise_key(key: str) -> str:
    """``X-Api-Key``, ``x.api.key``, ``xApiKey`` and ``X_API_KEY`` all become ``X_API_KEY``."""
    return _KEY_SEPARATOR_RE.sub("_", _CAMEL_BREAK_RE.sub("_", key)).upper()


def _key_looks_sensitive(key: str) -> bool:
    """True for a key or variable name that names a secret, in any case style.

    The name is normalised first (camelCase split, ``-``, ``.`` and spaces read as ``_``),
    so header-style and camelCase names match the same rules as snake_case ones.
    """
    if key.lower() in _SENSITIVE_KEYS:
        return True
    normalised = _normalise_key(key)
    if normalised.lower() in _SENSITIVE_KEYS:
        return True
    if normalised.endswith(_SENSITIVE_SUFFIXES):
        return True
    # Without the camelCase split too: "DB_PaSSWORD" splits to "DB_PA_SSWORD", which the
    # suffix test would miss, and the pre-1.24.0 plain upper-casing caught it.
    plain = _KEY_SEPARATOR_RE.sub("_", key).upper()
    return (
        plain.endswith(_SENSITIVE_SUFFIXES)
        or plain.endswith(_GLUED_SENSITIVE_SUFFIXES)
        or plain.endswith(_GLUED_KEY_MATERIAL_SUFFIXES)
    )


def _key_names_collection(key: str) -> bool:
    """True for a plural name that holds several secrets (``secrets``, ``apiKeys``,
    ``GITHUB_TOKENS``), normalised as in ``_key_looks_sensitive``."""
    normalised = _normalise_key(key)
    return normalised.lower() in _COLLECTION_KEYS or normalised.endswith(_COLLECTION_SUFFIXES)


def _key_hides_value(key: str, value: Any) -> bool:
    """Whether ``value`` under ``key`` is kept out of the audit record and the HITL summary.

    The approver's signing display has its own, narrower rule
    (``hitl_approver._approver_hides_value``): over-hiding is cheap in a log, but there it
    hides what the operator signs.

    A bool is never a secret, and hiding one hides security toggles ("skipAuth": true)
    whose names end like a secret's. Under a plural collection name only text, bytes and
    containers are hidden: a number or None there is a count (``max_tokens``), while a
    number under a singular name (a PIN under ``secret``) is still hidden.
    """
    if not key or isinstance(value, bool):
        return False
    if _key_looks_sensitive(key):
        return True
    return _key_names_collection(key) and isinstance(value, str | bytes | dict | list | tuple)


def _sanitize_value(value: Any, key: str = "") -> Any:
    """Redact or truncate a single argument value."""
    if _key_hides_value(key, value):
        return "<redacted>"
    if isinstance(value, bytes):
        return f"<binary {len(value)} bytes>"
    if isinstance(value, str):
        redacted = _redact_string(value)
        if len(redacted) > _MAX_ARG_LEN:
            return redacted[:_MAX_ARG_LEN] + f"...<truncated {len(redacted.encode())} bytes>"
        return redacted
    if isinstance(value, dict):
        # Keys are scanned too: a secret used as a key is still a secret in the file.
        return {
            (_redact_string(k) if isinstance(k, str) else k): _sanitize_value(
                v, k if isinstance(k, str) else ""
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_sanitize_value(v) for v in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    # Anything else (a model, an exception, a datetime) would reach JSONRenderer and be
    # rendered through repr() after this processor has run, unscanned. Render it here.
    return _sanitize_value(repr(value))


def _sanitize_processor(logger: Any, method: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    """structlog processor that sanitizes every field in log events.

    Applied to the whole event_dict, not just the ``args`` sub-mapping, so
    credential values leaking into ``error``, ``detail``, or any other key
    are still caught. ``event``/``level``/``logger``/``timestamp``/``status``
    are exempt from key redaction and truncation, so they cannot be silently
    clobbered, but still get the value and pattern passes. Top-level key names get
    them too. After this, every string the renderer writes has been redacted, which
    is what lets ``_redact_record`` leave the rendered line alone (``_RenderedLine``).
    """
    for k, v in list(event_dict.items()):
        if k in _PRESERVE_KEYS:
            event_dict[k] = _redact_string(v) if isinstance(v, str) else _sanitize_value(v)
            continue
        value = _sanitize_value(v, k)
        safe_key = _redact_string(k) if isinstance(k, str) else k
        if safe_key != k:
            del event_dict[k]
        event_dict[safe_key] = value
    return event_dict


class _RenderedLine(str):
    """A log line rendered by ``configure_logging``'s structlog chain, all of whose values
    ``_sanitize_processor`` has already redacted.

    ``_redact_record`` does not run the pattern passes over such a line again. In the
    rendered JSON a value's newline, tab or non-ASCII space is an escape sequence, not
    whitespace, so a URL run read from the line continued past the value's closing quote,
    and redacting it deleted the quote and the separator: the record was no longer JSON
    (an agent could do that to its own ``tool_call`` line). Matched by exact type, so only
    this module's renderer produces one.
    """

    __slots__ = ()


def _mark_rendered(logger: Any, method: str, rendered: Any) -> Any:
    """Last processor: tag the rendered line as already sanitised."""
    return _RenderedLine(rendered) if type(rendered) is str else rendered


# ── Logger configuration ─────────────────────────────────────────────────────


class _RedactionFilter(logging.Filter):
    """Apply value and pattern redaction to stdlib log records on the stderr handler (F-05).

    The structlog ``_sanitize_processor`` only scrubs records emitted through structlog
    loggers. Third-party libraries (uvicorn / starlette / fastmcp) log via plain stdlib
    logging, bypassing it — and under the long-lived HTTP process their stderr is captured
    persistently by PM2. A dependency that logs an ``Authorization: Bearer <token>`` header at
    DEBUG would otherwise persist the secret. This filter runs the same pattern redaction over
    every formatted stderr record so a leaked bearer/token never reaches the log.

    That includes the traceback. ``Formatter.format`` appends ``exc_info`` and
    ``stack_info`` after the filter has run, so they are formatted and redacted here and
    the raw exception is dropped from the record. FastMCP logs every tool exception with
    ``logger.exception``, and exception text is where a DSN or a query-string token turns up.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        _redact_record(record)
        return True


_exc_formatter = logging.Formatter()


_PLAIN_ARG_TYPES = (str, int, float, bool, type(None))


def _redact_arg(arg: Any) -> Any:
    return _redact_string(arg) if isinstance(arg, str) else arg


def _redact_record(record: logging.LogRecord) -> None:
    """Redact a stdlib record in place: message, args, traceback and stack info.

    ``args`` keeps its shape when every element is a plain str/number: each string is
    redacted where it stands, and so is the ``msg`` template. Formatters that unpack
    ``record.args`` themselves (uvicorn's ``AccessFormatter`` takes five) keep working, and
    ``%d`` still gets an int (audit R3-01). Any other arg (an object, a container) may
    render a secret through its ``repr``, so such a record is flattened to its redacted
    ``getMessage()`` with empty ``args``, as before. So is one whose assembled message
    still holds a secret after the per-part pass: a DSN built from ``"%s:%s"`` exists only
    once the parts are joined.

    The raw ``exc_info`` is dropped once it has been formatted, because a handler such as
    Rich's rebuilds the traceback from it rather than using ``exc_text``.

    A ``_RenderedLine`` (scoped-mcp's own structlog output, redacted value by value before
    rendering) keeps its message as it is: a second pass over rendered JSON can break it.
    """
    try:
        args = record.args
        if type(record.msg) is _RenderedLine and not args:
            pass  # values redacted before rendering; the line itself must stay JSON
        elif (
            isinstance(record.msg, str)
            and isinstance(args, tuple)
            and all(isinstance(a, _PLAIN_ARG_TYPES) for a in args)
        ):
            record.msg = _redact_string(record.msg)
            record.args = tuple(_redact_arg(a) for a in args)
        elif (
            isinstance(record.msg, str)
            and isinstance(args, Mapping)
            and all(isinstance(v, _PLAIN_ARG_TYPES) for v in args.values())
        ):
            record.msg = _redact_string(record.msg)
            record.args = {k: _redact_arg(v) for k, v in args.items()}
        else:
            record.msg = _redact_string(record.getMessage())
            record.args = ()
        if record.args:
            assembled = record.getMessage()
            redacted = _redact_string(assembled)
            if redacted != assembled:
                record.msg = redacted
                record.args = ()
    except Exception:
        # Fail closed: a record whose message cannot be built (a %-mismatch, say) would
        # reach handleError, which prints the raw args. Keep the record, drop the text.
        record.msg = "<log message dropped: it could not be formatted for redaction>"
        record.args = ()
    try:
        if record.exc_info:
            record.exc_text = _exc_formatter.formatException(record.exc_info)
            record.exc_info = None
        if record.exc_text:
            record.exc_text = _redact_string(record.exc_text)
        if record.stack_info:
            record.stack_info = _redact_string(record.stack_info)
    except Exception:
        # Fail closed here: an unformattable traceback is dropped, not printed raw.
        record.exc_info = None
        record.exc_text = "<traceback dropped: redaction failed>"
        record.stack_info = None


def _install_redacting_record_factory() -> None:
    """Redact every stdlib LogRecord when it is created, whichever logger made it.

    A handler filter only covers records that reach that handler. FastMCP's ``fastmcp.*``
    loggers have their own Rich handlers and ``propagate=False``, and it replaces those
    handlers whenever it reconfigures, so a filter attached to them can be dropped. The
    factory runs after the level check, for every logger, before any handler sees the
    record. Installed once; a second call does not wrap it again.
    """
    current = logging.getLogRecordFactory()
    if getattr(current, "_scoped_mcp_redacting", False):
        return

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = current(*args, **kwargs)
        _redact_record(record)
        return record

    factory._scoped_mcp_redacting = True  # type: ignore[attr-defined]
    logging.setLogRecordFactory(factory)


class _PrivateRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """A RotatingFileHandler whose files are 0600, including after a rollover.

    ``doRollover`` renames the current file, which keeps its mode, and calls ``_open``
    for the new one, so overriding ``_open`` covers both. A process-wide ``os.umask``
    would do the same for every file every module writes, which is not ours to change.

    Unlike the shared agent-bus file, this one is scoped-mcp's own, so an existing file
    this process owns is tightened to 0600 as well (a log written by an older version, or
    reused across a restart). One owned by someone else is left alone.
    """

    def _open(self) -> Any:
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_APPEND | os.O_CREAT, _LOG_FILE_MODE)
        try:
            st = os.fstat(fd)
            if st.st_uid == os.geteuid() and st.st_mode & 0o077:
                os.fchmod(fd, _LOG_FILE_MODE)
        except OSError:
            pass  # never let a mode fix stop logging
        return self._builtin_open(fd, self.mode, encoding=self.encoding, errors=self.errors)


def _ensure_private_dir(path: str) -> None:
    """Create the log file's directory 0700 if it is missing. An existing one is left as is.

    In production the launcher creates it first (``mkdir -m 0700``); this covers every
    other way of starting scoped-mcp. Never loosens: ``mkdir`` does not touch a
    directory that already exists. Nor does it tighten one: ``--audit-log ~/audit.log``
    would otherwise chmod the home directory.
    """
    Path(path).parent.mkdir(mode=_LOG_DIR_MODE, parents=True, exist_ok=True)


def configure_logging(audit_log: str | None = None, ops_log: str | None = None) -> None:
    """Configure structlog. Call once at server startup.

    Args:
        audit_log: optional file path for audit stream output.
        ops_log:   optional file path for ops stream output.

    File sinks use a size-based ``RotatingFileHandler`` so a long-lived HTTP process
    (SMCP-15) cannot grow a single audit/ops file without bound. Under the legacy
    stdio-per-turn launcher each short-lived process writes a small per-pid file that
    never reaches the rotation threshold, so behaviour there is unchanged. Tunable via
    ``SCOPED_MCP_LOG_MAX_BYTES`` (default 50 MiB) and ``SCOPED_MCP_LOG_BACKUPS``
    (default 5); set max-bytes to 0 to disable rotation.
    """
    # Route through stdlib so file handlers can be attached per named logger.
    # JSONRenderer already serialises the event; %(message)s preserves it as-is.
    structlog.configure(
        processors=[
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.TimeStamper(fmt="iso"),
            _sanitize_processor,
            structlog.processors.JSONRenderer(),
            _mark_rendered,
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
    )

    # Before the first record is written, so even the startup lines are covered. server.py
    # extends it with the manifest's ${VAR} names once the manifest is loaded.
    configure_value_redaction()

    _json_fmt = logging.Formatter("%(message)s")

    # All log output goes to stderr — stdout is the stdio JSON-RPC wire.
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    # DEBUG is for scoped-mcp's own loggers. httpx logs every request at INFO and
    # httpcore traces each connection at DEBUG, which buried the real errors in stderr.
    for _name in ("httpx", "httpcore"):
        logging.getLogger(_name).setLevel(logging.WARNING)
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(_json_fmt)
    stderr_handler.addFilter(_RedactionFilter())  # F-05: scrub stdlib/dep logs on stderr
    # And every record, including FastMCP's, which never reaches root (vikunja#1075).
    _install_redacting_record_factory()
    root.addHandler(stderr_handler)

    # Rotation knobs — bound disk for a long-lived process; no-op for tiny stdio files.
    max_bytes = int(os.environ.get("SCOPED_MCP_LOG_MAX_BYTES", str(50 * 1024 * 1024)))
    backups = int(os.environ.get("SCOPED_MCP_LOG_BACKUPS", "5"))

    def _file_handler(path: str) -> logging.Handler:
        # maxBytes=0 disables rotation (stdlib RotatingFileHandler semantics).
        _ensure_private_dir(path)
        fh = _PrivateRotatingFileHandler(
            path, maxBytes=max(max_bytes, 0), backupCount=max(backups, 0)
        )
        fh.setFormatter(_json_fmt)
        return fh

    # Optional file sinks: named loggers propagate to root (stderr) AND write to file.
    if audit_log:
        logging.getLogger("audit").addHandler(_file_handler(audit_log))

    if ops_log:
        logging.getLogger("ops").addHandler(_file_handler(ops_log))


def get_audit_logger() -> structlog.stdlib.BoundLogger:
    return structlog.get_logger("audit")


def get_ops_logger() -> structlog.stdlib.BoundLogger:
    return structlog.get_logger("ops")


# ── @audited decorator ───────────────────────────────────────────────────────


# Per-call annotations a module adds to the call's audit record (mcp_proxy's
# result_attributes). audited() opens a fresh dict for each call; the tool body runs in the
# same task, so it sees that dict and writes into it.
_call_annotations: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "scoped_mcp_call_annotations", default=None
)


def annotate_call(**fields: Any) -> None:
    """Add fields to the in-flight call's ``tool_call`` audit record. No-op outside one.

    For bounded, non-sensitive values only (counts of short plain strings); the caller is
    responsible for that, as mcp_proxy_config.count_values() is.
    """
    current = _call_annotations.get()
    if current is not None:
        current.update(fields)


def _set_result_span_attributes(annotations: dict[str, Any]) -> None:
    """One ``scoped_mcp.result.<name>`` span attribute (a JSON string) per extractor."""
    attrs = annotations.get("result_attrs")
    if not attrs:
        return
    try:
        from opentelemetry import trace as _otel

        span = _otel.get_current_span()
        if span.is_recording():
            for name, counts in attrs.items():
                span.set_attribute(f"scoped_mcp.result.{name}", json.dumps(counts, sort_keys=True))
    except ImportError:
        pass


def _agent_facing_error(exc: Exception, tool_name: str, agent_id: str) -> Exception | None:
    """The exception the agent should get in place of ``exc``, or None to re-raise it.

    FastMCP sends a tool exception's text to the client, so text that did not come from
    scoped-mcp itself is screened here, on the one path every tool call takes.

    - ``UpstreamToolError`` (from mcp_proxy: an upstream ``isError`` result, a JSON-RPC
      error, or any other client exception that is not a transport or httpx error): the
      upstream text goes through the same response filter as a success result. A ``block`` rule
      raises its own error from here, so the upstream text never reaches the agent.
    - httpx errors: ``str(HTTPStatusError)`` carries the request URL, which is the
      credential for a webhook module (code review bf70804095cc332e). Only the method and
      status, or the transport error's class, reach the agent.
    - Anything else keeps its text, but known secret values in it are redacted by the
      same by-value pass the log sinks run (so values ``_is_redactable_value`` skips,
      shorter than ``_MIN_REDACT_VALUE_LEN`` or all digits, are left as they are), and
      so is the userinfo of every ``scheme://`` URL, which catches a credential
      scoped-mcp was never configured with (an upstream's own). ``mask_error_details``
      stays off: it would hide the validation and scope errors agents act on.
    """
    from fastmcp.exceptions import ToolError

    from .exceptions import UpstreamToolError

    if isinstance(exc, UpstreamToolError):
        text = exc.upstream_text
        if _response_filter is not None:
            text = _response_filter.filter_response(text, tool_name, agent_id)
        return ToolError(_redact_error_text(text))

    http_text = _http_error_text(exc)
    if http_text is not None:
        return ToolError(http_text)

    try:
        text = str(exc)
    except Exception:
        return ToolError(f"tool failed: {type(exc).__name__}")
    redacted = _redact_error_text(text)
    if redacted == text:
        return None  # nothing to hide: FastMCP reports it as it always has
    return ToolError(redacted)


#: What replaces text a response filter ``block`` rule matched, or that could not be
#: filtered, wherever the text is reported rather than returned as a tool error.
WITHHELD_TEXT = "[withheld by response filter]"


def screen_reported_text(text: str, source: str, agent_id: str, *, patterns: bool = False) -> str:
    """Text from outside scoped-mcp, made fit to report: to an agent, or to a trace store.

    The response filter first, as for a tool result (a ``block`` rule, or a filter that
    fails, withholds the whole text), then known secret values and URL userinfo. With
    ``patterns``, also the token-shaped pattern passes the log sinks run; those blank
    ordinary hex ids, so agent-facing text leaves them off. ``source`` is the name the
    filter logs a match under.
    """
    if _response_filter is not None:
        try:
            filtered = _response_filter.filter_response(text, source, agent_id)
        except Exception as exc:
            log_screening_failure("response_filter_failed", type(exc).__name__)
            return WITHHELD_TEXT
        if not isinstance(filtered, str):
            log_screening_failure("response_filter_failed", f"returned {type(filtered).__name__}")
            return WITHHELD_TEXT
        text = filtered
    return _redact_string(text) if patterns else _redact_error_text(text)


#: Seconds between two ops-log lines for the same screening failure.
SCREENING_FAILURE_LOG_INTERVAL = 60.0
_screening_failure_logged: dict[str, float] = {}


def log_screening_failure(event: str, error: str) -> None:
    """Record, at most once a minute per ``event``, that screening failed closed.

    Failing closed withholds text, which reads like a block-rule match or plain missing
    telemetry. This line is the operator's way to tell them apart. ``error`` is a class
    name or a type description, never the text that failed to screen.
    """
    now = time.monotonic()
    last = _screening_failure_logged.get(event)
    if last is not None and now - last < SCREENING_FAILURE_LOG_INTERVAL:
        return
    _screening_failure_logged[event] = now
    with contextlib.suppress(Exception):
        get_ops_logger().warning(event, error=error)


def _redact_error_text(text: str) -> str:
    """Known secret values, then URL userinfo. Not the pattern passes (hex, JWT, bearer):
    they would blank ordinary ids, such as commit SHAs, that agents need in error text."""
    return _redact_url_userinfo(_redact_values(text))


def _http_error_text(exc: Exception) -> str | None:
    """The agent-facing text for an httpx error, without its URL; None if not one."""
    try:
        import httpx
    except ImportError:  # pragma: no cover - fastmcp depends on httpx
        return None

    def _method() -> str:
        try:
            return exc.request.method  # type: ignore[attr-defined]
        except (AttributeError, RuntimeError):  # RequestError without a request attached
            return "HTTP"

    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        # The standard phrase, not the response's: the reason line is the server's text.
        text = f"upstream {_method()} returned HTTP {code} {httpx.codes.get_reason_phrase(code)}"
        if code == 429:
            text += "; rate limited, retry later"
        return text.strip()
    if isinstance(exc, httpx.RequestError):
        text = f"upstream {_method()} request failed: {type(exc).__name__}"
        if isinstance(exc, httpx.TimeoutException):
            text += "; retry later"
        return text
    if isinstance(exc, httpx.InvalidURL):
        return "upstream request failed: InvalidURL"
    return None


def audited(tool_name: str) -> Callable:
    """Decorator factory that wraps a tool handler with audit logging.

    Applied by the registry — module authors do not call this directly.
    Scope enforcement is the module's responsibility (see ``AGENTS.md``);
    ``@audited`` does not call ``scope_strategy.enforce()``.

    Args:
        tool_name: the namespaced tool name (e.g. "filesystem_read_file").
    """

    def decorator(fn: Callable) -> Callable:
        # Capture agent_ctx at decoration time from the bound method's __self__.
        # get_tool_methods() returns bound methods, so __self__ is the module instance.
        # Falling back to args[0] at call time handles the unbound case in tests.
        _bound_self = getattr(fn, "__self__", None)
        _agent_ctx_from_binding = getattr(_bound_self, "agent_ctx", None)

        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            logger = get_audit_logger()
            start = time.monotonic()

            agent_ctx = _agent_ctx_from_binding or (
                getattr(args[0], "agent_ctx", None) if args else None
            )
            default_agent_id = agent_ctx.agent_id if agent_ctx else "unknown"

            # Per-connection identity: session_id (and, forward-compat, agent_id) come from
            # the in-flight request context, not the process globals — so one long-lived HTTP
            # process keeps distinct session ids across concurrent clients. Falls back to the
            # process SESSION_ID / env agent_id on stdio or outside a request.
            identity = resolve_request_identity(default_agent_id, SESSION_ID)
            agent_id = identity.agent_id
            session_id = identity.session_id

            _inject_session_id_to_current_span(session_id)

            # The dispatcher run and task this call belongs to, or None. The session
            # module's per-call verdict, so a run id the launch-record binding or the
            # registry's owner guard refused is never recorded. Attribution only.
            from .session import call_identity

            run_id, task_id = call_identity(getattr(agent_ctx, "agent_type", "unknown"))

            log_kwargs: dict[str, Any] = {
                "tool": tool_name,
                "agent_id": agent_id,
                "session_id": session_id,
                "run_id": run_id,
                "task_id": task_id,
            }
            if _log_args:
                log_kwargs["args"] = kwargs

            annotations: dict[str, Any] = {}
            token = _call_annotations.set(annotations)
            try:
                result = await fn(*args, **kwargs)
                elapsed_ms = round((time.monotonic() - start) * 1000, 2)

                if _response_filter is not None:
                    result = _response_filter.filter_response(result, tool_name, agent_id)

                _set_result_span_attributes(annotations)
                logger.info(
                    "tool_call", status="ok", elapsed_ms=elapsed_ms, **annotations, **log_kwargs
                )

                if _agent_bus_emit and _agent_bus_comms_dir:
                    with contextlib.suppress(RuntimeError):
                        _t = asyncio.create_task(
                            _emit_agent_bus_event(tool_name, agent_id, "ok", elapsed_ms, session_id)
                        )
                        _t.add_done_callback(lambda _: None)

                return result
            except asyncio.CancelledError:
                # A BaseException, so `except Exception` below never sees it. The client
                # cancelled (notifications/cancelled, a dropped connection, a deadline)
                # possibly after the request went upstream, so the call may have had its
                # effect: record it, then let the cancellation through.
                elapsed_ms = round((time.monotonic() - start) * 1000, 2)
                logger.warning(
                    "tool_cancelled", status="cancelled", elapsed_ms=elapsed_ms, **log_kwargs
                )
                if _agent_bus_emit and _agent_bus_comms_dir:
                    with contextlib.suppress(RuntimeError):
                        _t = asyncio.create_task(
                            _emit_agent_bus_event(
                                tool_name, agent_id, "cancelled", elapsed_ms, session_id
                            )
                        )
                        _t.add_done_callback(lambda _: None)
                raise
            except Exception as exc:
                from .exceptions import ScopeViolation  # avoid circular at module level

                elapsed_ms = round((time.monotonic() - start) * 1000, 2)
                if isinstance(exc, ScopeViolation):
                    logger.warning(
                        "scope_violation",
                        status="blocked",
                        error=str(exc),
                        elapsed_ms=elapsed_ms,
                        **log_kwargs,
                    )
                else:
                    logger.error(
                        "tool_error",
                        status="error",
                        error=type(exc).__name__,
                        elapsed_ms=elapsed_ms,
                        **log_kwargs,
                    )

                if _agent_bus_emit and _agent_bus_comms_dir:
                    with contextlib.suppress(RuntimeError):
                        _t = asyncio.create_task(
                            _emit_agent_bus_event(
                                tool_name,
                                agent_id,
                                "error",
                                elapsed_ms,
                                session_id,
                                type(exc).__name__,
                            )
                        )
                        _t.add_done_callback(lambda _: None)

                replacement = _agent_facing_error(exc, tool_name, agent_id)
                if replacement is not None:
                    raise replacement from None
                raise
            finally:
                _call_annotations.reset(token)

        return wrapper

    return decorator

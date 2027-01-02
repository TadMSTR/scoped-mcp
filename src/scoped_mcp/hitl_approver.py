"""``scoped-mcp-approve`` — the signing approver for HITL requests.

Run by the operator, in a terminal, as an account that alone can read the
approver private key (typically via ``sudo -u <approver-account>``, which asks
for the operator's password). It is the only thing that can produce an approval
an agent with ``hitl.signing.mode: enforce`` will accept.

    scoped-mcp-approve <approval_id>          # show the request, ask, sign
    scoped-mcp-approve --pager <approval_id>  # read the request in less first
    scoped-mcp-approve --deny <approval_id>   # drop the request

What it does on approve:

1. Reads the pending record for ``approval_id`` from the state backend.
2. Recomputes the full SHA-256 of the canonical arguments stored in that record
   and **refuses** unless both the stored digest and the stored short
   ``args_hash`` match it. The statement it signs carries the recomputed digest.
   The requesting agent can write that record, so a stored summary or hash
   proves nothing by itself; what is displayed and what is signed must both be
   derived from the same arguments.
3. Shows agent, tool and those arguments — nothing truncated or pattern-redacted,
   scalar values under credential names replaced by their length and a digest prefix
   (``_approver_hides_value``, narrower than the audit log's list: identifiers such as
   ``public_key``, ``object_key`` and ``session`` are shown, a key-material name such as
   ``ssh_key`` only when its value is a public key; a bool or a toggle literal such as
   ``'1'``, ``'off'`` or ``''`` is shown under any name; nothing is hidden for its content;
   hidden, but still distinguishable; a dict or list under such a key is shown member
   by member, and every scalar below it is hidden too unless it is a toggle literal, or
   its own key is a plain one such as ``role`` (a short string with no space or colon), a
   location (``url``, ``token_url``: scheme, host and path shown, userinfo, query and
   fragment each a tag keyed per run, with no length), a scope or an identity/policy name
   such as ``role_arn``),
   and every control or non-ASCII character
   escaped so the text cannot redraw the terminal. After the arguments comes a short
   summary (tool, size, digest, the top-level values, each line cut at 160 columns), so
   the last thing above ``Approve? [y/N]`` is never agent padding. The summary is the only
   cut text; the arguments above it are whole. ``--pager`` shows the whole rendering in
   ``less`` first.
4. On ``y``: claims the pending record (atomically), signs the statement and
   writes it as the pre-approval token, valid for at most 120 s.

It never takes a key, a hash or a statement on the command line, and it refuses
to run without a terminal. It reads its own configuration file — never an agent's
environment — and refuses both that file and the private key if anyone but their
owner can read them.

Configuration (YAML), default ``~/.config/scoped-mcp/approver.yml`` of the
account running the command (resolved from the password database, not $HOME, so
``sudo`` environment handling cannot redirect it)::

    state_url: redis://…            # the same Dragonfly the agents' proxies use
    private_key_path: /…/approver.key   # PEM PKCS#8 Ed25519, mode 0400/0600
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import hmac
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import termios
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import yaml

from .audit import (
    _GLUED_KEY_MATERIAL_SUFFIXES,
    _GLUED_SENSITIVE_SUFFIXES,
    _KEY_SEPARATOR_RE,
    _key_names_collection,
    _normalise_key,
)
from .hitl import (
    ISSUED_MARKER_DECIDED,
    ISSUED_MARKER_GRACE_SECONDS,
    _canonical_args_digest,
    _issued_key,
    _otp_key,
    _preapproval_key,
    _short_args_hash,
)
from .hitl_events import DENY_TOMBSTONE_TTL_SECONDS, deny_tombstone_key
from .hitl_signing import (
    MAX_LIFETIME_SECONDS,
    SigningKeyError,
    build_statement,
    check_owner_only,
    load_private_key,
    sign_statement,
)
from .state import _sanitize_key_component

EXIT_OK = 0
EXIT_REFUSED = 1  # operator said no, or no terminal
EXIT_CONFIG = 2
EXIT_NOT_FOUND = 3
EXIT_MISMATCH = 5


def _default_config_path() -> Path:
    home = pwd.getpwuid(os.geteuid()).pw_dir
    return Path(home) / ".config" / "scoped-mcp" / "approver.yml"


def load_config(path: Path) -> dict[str, str]:
    check_owner_only(path)
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError) as e:
        raise SigningKeyError(f"cannot read config {path}: {type(e).__name__}") from None
    if not isinstance(data, dict):
        raise SigningKeyError(f"config {path} must be a mapping")
    missing = [k for k in ("state_url", "private_key_path") if not data.get(k)]
    if missing:
        raise SigningKeyError(f"config {path} is missing: {', '.join(missing)}")
    return {"state_url": str(data["state_url"]), "private_key_path": str(data["private_key_path"])}


# ``hitl._generate_approval_id`` produces ``{agent_id}.{12 lowercase hex}``. Anything
# else is refused before it names a state key. ASCII only (str.isalnum() would accept
# other scripts' letters and digits), and no glob or separator characters.
_APPROVAL_ID_RE = re.compile(r"\A([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\.([0-9a-f]{12})\Z")


def parse_approval_id(approval_id: str) -> str | None:
    """Return the agent_id encoded in ``{agent_id}.{hex}``, or None if malformed."""
    m = _APPROVAL_ID_RE.match(approval_id)
    return m.group(1) if m else None


def _prefix(agent_id: str) -> str:
    # Must match DragonflyBackend's agent-scoped prefix exactly.
    return f"scoped-mcp:{_sanitize_key_component(agent_id)}:"


def _fingerprint(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, default=str)
    digest = hashlib.sha256(canonical.encode()).hexdigest()[:12]
    return f"<hidden: {len(canonical)} chars, sha256 {digest}>"


# A URL's userinfo, query and fragment are hidden on their own (_display_location), so each
# can be short: "admin:hunter2" as a length and a bare sha256 prefix is guessable offline from
# the screen. These parts get a tag keyed per run instead, with no length: two parts
# still look different on one screen, and the tag is useless off it.
_RUN_KEY = os.urandom(32)


def _part_fingerprint(text: str) -> str:
    tag = hmac.new(_RUN_KEY, text.encode(), hashlib.sha256).hexdigest()[:12]
    return f"<hidden, tag {tag}>"


# What the approver hides (2280a4f2319db890). Not the audit log's list: that one hides
# every *_KEY name and Vault identifiers (session, accessor, lease_id, role_id), which is
# cheap in a log but here hid what the operator signs (whose public key, which object,
# which session). Three classes:
#
#   credential names    always hidden: passwords, tokens, secrets, credentials,
#                       authorization, cookies, bearer and auth values, API, private,
#                       secret and access keys, Vault secret_id, and the glued forms
#   key-material names  hidden unless the value is a public key: ssh_key, deploy_key,
#                       signing_key, the glued sshkey and the like hold either half
#                       of a key pair
#   everything else     shown: public_key, object_key, cache_key, session, accessor, ...
#
# Nothing is hidden for its content. The requesting agent writes every value, so a rule
# keyed on what a value looks like (a PEM block, a key body) is one it can meet on
# purpose: in a command that a shell runs, each line it hides is a line that runs unseen
# (F-01, R2-01). A private key under a plain name is shown, on the operator's terminal.
_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pass",
        "requirepass",
        "masterauth",
        "token",
        "secret",
        "credential",
        "credentials",
        "authorization",
        "auth",
        "auth_header",
        "cookie",
        "cookies",
        "bearer",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "private_key",
        "secret_key",
        "access_key",
        "client_secret",
        "secret_id",
    }
)
_CREDENTIAL_SUFFIXES = (
    "_TOKEN",
    "_PASSWORD",
    "_PASSWD",
    "_PASSPHRASE",
    "_PWD",
    "_PASS",
    "_SECRET",
    "_SECRET_ID",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_AUTH",
    "_AUTHORIZATION",
    "_AUTH_HEADER",
    "_COOKIE",
    "_COOKIES",
    "_API_KEY",
    "_APIKEY",
    "_PRIVATE_KEY",
    "_SECRET_KEY",
    "_ACCESS_KEY",
)
_KEY_MATERIAL_NAMES = (
    "SSH_KEY",
    "DEPLOY_KEY",
    "HOST_KEY",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "MASTER_KEY",
    "HMAC_KEY",
    "SESSION_KEY",
    "CLIENT_KEY",
    "TLS_KEY",
    "SSL_KEY",
    "JWT_KEY",
    "GPG_KEY",
    "PGP_KEY",
)
_PUBLIC_KEY_PREFIXES = (
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ssh-dss ",
    "ecdsa-sha2-",
    "sk-ssh-ed25519@openssh.com ",
    "sk-ecdsa-sha2-",
    "-----BEGIN PUBLIC KEY-----",
    "-----BEGIN RSA PUBLIC KEY-----",
    "-----BEGIN SSH2 PUBLIC KEY-----",
    "-----BEGIN PGP PUBLIC KEY BLOCK-----",
)


def _names_credential(key: str) -> bool:
    if key.lower() in _CREDENTIAL_KEYS:
        return True
    normalised = _normalise_key(key)
    if normalised.lower() in _CREDENTIAL_KEYS or normalised.endswith(_CREDENTIAL_SUFFIXES):
        return True
    # Without the camelCase split, as audit._key_looks_sensitive does ("DB_PaSSWORD").
    plain = _KEY_SEPARATOR_RE.sub("_", key).upper()
    return plain.endswith(_CREDENTIAL_SUFFIXES) or plain.endswith(_GLUED_SENSITIVE_SUFFIXES)


def _names_key_material(key: str) -> bool:
    # Both spellings, as _names_credential: the camelCase split reads "ssh_KeY" as SSH_KE_Y.
    plain = _KEY_SEPARATOR_RE.sub("_", key).upper()
    for form in (_normalise_key(key), plain):
        if any(form == n or form.endswith("_" + n) for n in _KEY_MATERIAL_NAMES):
            return True
    return plain.endswith(_GLUED_KEY_MATERIAL_SUFFIXES)


def _is_public_key(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(_PUBLIC_KEY_PREFIXES)


# A toggle is not a secret worth hiding from the person signing for it, whatever its name
# (the broad rule): ``'1'`` and ``'0'`` under ``*_PASSWORD`` must look different,
# and ``DB_PASSWORD=""`` is what turns authentication off (2280a4f2319db890).
_TOGGLE_WORDS = frozenset(
    {
        "",
        "0",
        "1",
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "y",
        "n",
        "enabled",
        "disabled",
        "enable",
        "disable",
    }
)


def _is_toggle_literal(value: Any) -> bool:
    if isinstance(value, bool):
        return False  # shown by its own rule
    if isinstance(value, int):
        return value in (0, 1)
    return isinstance(value, str) and value.strip().lower() in _TOGGLE_WORDS


def _approver_hides_value(key: str, value: Any) -> bool:
    """Whether the signing display shows ``value`` under ``key`` as a fingerprint.

    Never a bool, or a toggle literal (``'1'``, ``'true'``, ``0``, ``''``), under any name:
    what is signed turns on or off on that value.
    """
    if isinstance(value, bool) or _is_toggle_literal(value):
        return False
    if not key:
        return False
    if _names_credential(key):
        return True
    if _names_key_material(key):
        return not _is_public_key(value)
    # Plural names (secrets, api_keys): text and containers only, a number is a count.
    return _key_names_collection(key) and isinstance(value, str | bytes | dict | list | tuple)


# Member keys whose value may be shown under a secret-looking ancestor: what they hold says
# what is being signed (``auth: {"role": "admin"}``). The key alone doesn't make the value
# safe to show (``scheme: "Basic <b64>"``, ``user: "name:password"``), so the value must also
# be a short, token-free string: no space, no colon (``_PLAIN_MEMBER_VALUE``).
_PLAIN_MEMBER_KEYS = frozenset({"role", "type", "scheme", "mode", "username", "user"})
_PLAIN_MEMBER_VALUE = re.compile(r"[A-Za-z0-9_.@-]{1,64}")


def _plain_member(key: str, value: Any) -> bool:
    return (
        key.lower() in _PLAIN_MEMBER_KEYS
        and isinstance(value, str)
        and _PLAIN_MEMBER_VALUE.fullmatch(value) is not None
    )


# Three more member classes under a credential-named ancestor (2280a4f2319db890): where a
# credential is sent, what it may do, and whose it is. Each still loses to a credential
# name (``client_secret``, ``access_token``): ``_approver_hides_value`` runs first. Keys
# are compared on the normalised lower form too, so ``tokenUrl`` is ``token_url``.
_LOCATION_MEMBER_KEYS = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "token_url",
        "auth_url",
        "authorize_url",
        "issuer",
        "host",
        "server",
        "redirect_uri",
    }
)
_SCOPE_MEMBER_KEYS = frozenset({"scope", "scopes", "permissions", "grant_type", "audience", "aud"})
_IDENTITY_MEMBER_KEYS = frozenset(
    {
        "role_arn",
        "arn",
        "policy",
        "policies",
        "region",
        "account",
        "account_id",
        "tenant",
        "tenant_id",
        "client_id",
        "key_id",
        "kid",
    }
)
# A policy document is not a credential: its members are shown unless their own name hides them.
_POLICY_MEMBER_KEYS = frozenset({"policy", "policies"})
_SCOPE_VALUE = re.compile(r"[A-Za-z0-9_.:/@*-]{1,128}")
_IDENTITY_VALUE = re.compile(r"[A-Za-z0-9_.:/@=+,-]{1,256}")
# A URL is shown only when nothing in it can be read two ways. urlsplit drops tab, CR and
# LF, and a WHATWG client reads "\" as "/" (``https://a.example\@b.example`` goes to
# a.example, but urlsplit's host is b.example), so a value with either, or with a host that
# isn't a plain name, IPv4 or bracketed IPv6 address, is hidden whole, as before.
_URL_TEXT = re.compile(r"[\x21-\x5b\x5d-\x7e]{1,2048}")
_HOST_PORT = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
    r"[A-Za-z0-9])?)*\.?|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?"
)


def _is_policy_key(key: str) -> bool:
    return bool({key.lower(), _normalise_key(key).lower()} & _POLICY_MEMBER_KEYS)


def _member_class(key: str) -> frozenset[str] | None:
    names = {key.lower(), _normalise_key(key).lower()}
    for cls in (_LOCATION_MEMBER_KEYS, _SCOPE_MEMBER_KEYS, _IDENTITY_MEMBER_KEYS):
        if names & cls:
            return cls
    return None


def _display_location(value: str) -> str | None:
    """``scheme://host[:port]/path`` of a URL, userinfo, query and fragment replaced by tags.

    None when the value is not one the operator can read one way only.
    """
    if _URL_TEXT.fullmatch(value) is None:
        return None
    if "://" not in value:
        # A bare host (``host: "vault.example:8200"``).
        return value if _HOST_PORT.fullmatch(value) else None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc or urlunsplit(parts) != value:
        return None
    # A "/", "?" or "#" inside userinfo ends the netloc early, so the credential would be
    # shown as host, port or path (``https://AbC9/dEf+g@h.example/``). An "@" after the
    # authority means the userinfo boundary can't be trusted: hide the whole URL.
    if "@" in parts.path or "@" in parts.query or "@" in parts.fragment:
        return None
    userinfo, at, hostport = parts.netloc.rpartition("@")
    if _HOST_PORT.fullmatch(hostport) is None:
        return None
    shown = f"{parts.scheme}://"
    if at:
        shown += f"{_part_fingerprint(userinfo)}@"
    shown += hostport + parts.path
    if parts.query:
        shown += f"?{_part_fingerprint(parts.query)}"
    if parts.fragment:
        shown += f"#{_part_fingerprint(parts.fragment)}"
    return shown


def _scope_shown(value: Any, *, split: bool) -> bool:
    if not isinstance(value, str):
        return False
    # A space-separated OAuth scope string: every part must pass. A list member is one scope.
    parts = value.split(" ") if split else [value]
    return all(_SCOPE_VALUE.fullmatch(p) is not None for p in parts)


def _display_member(key: str, value: Any, *, in_list: bool = False) -> Any:
    """A scalar under a credential-named ancestor: shown, or its fingerprint."""
    # A bool first, as _display_value does: a list member under a scope key comes here.
    if isinstance(value, bool) or _is_toggle_literal(value) or _plain_member(key, value):
        return value
    cls = _member_class(key)
    if cls is _LOCATION_MEMBER_KEYS:
        shown = _display_location(value) if isinstance(value, str) else None
        return shown if shown is not None else _fingerprint(value)
    if cls is _SCOPE_MEMBER_KEYS:
        show = _scope_shown(value, split=not in_list)
    elif cls is _IDENTITY_MEMBER_KEYS:
        show = isinstance(value, str) and _IDENTITY_VALUE.fullmatch(value) is not None
    else:
        show = False
    return value if show else _fingerprint(value)


def _display_value(value: Any, key: str = "", under_secret: bool = False) -> Any:
    """What the operator reads before signing. It must show what is signed.

    Unlike the audit sanitiser, this never truncates and never pattern-redacts:
    the requesting agent controls every value, so text rewritten to
    ``<redacted-hex>`` (a commit SHA, say) or cut at 500 characters is text the
    operator approves without seeing. Only a value under a credential name
    (``_approver_hides_value``) is
    kept off the screen, and even then it is replaced by its length and a digest
    prefix, so two different hidden values never look identical. A bool is shown: it is
    never a secret, and a toggle such as ``skipAuth: true`` is what the operator most
    needs to read.

    A bool, or a toggle literal (``'1'``, ``'true'``, ``0``, ``''``), is shown under any
    name, for the same reason.

    A container under a credential name is shown member by member, never hidden
    whole, so its structure stays readable. Every scalar below that key is hidden,
    however deep, unless it is a toggle literal or its own key is one of four member
    classes (``_display_member``): a plain key (``role``, ``type``: a short string with no
    space or colon), a location (``url``, ``token_url``: ``scheme://host/path`` with
    userinfo, query and fragment replaced by per-run tags), a scope (``scopes``: each scope a short
    token) or an identity (``role_arn``, ``client_id``). ``auth: {"role": "admin",
    "basic": ...}`` shows the role and hides the rest, ``auth: {"scheme": "Basic <b64>"}``
    hides the scheme's value, and ``password: {"value": ...}`` hides the value. A member
    whose own name is a credential (``client_secret``) is hidden, whatever its class. A
    ``policy`` document is walked as if no credential name were above it. A list's members
    take the list's key, and a list the key hides passes that on: under a plural name a
    number is shown on its own (a count) but hidden as a member of the list
    (``secrets: [482913]``).
    """
    sensitive = _approver_hides_value(key, value)
    if isinstance(value, dict | list):
        below = under_secret or sensitive
        if below and not sensitive and _is_policy_key(key):
            below = False
        if isinstance(value, dict):
            return {k: _display_value(v, k, below) for k, v in value.items()}
        if below and not sensitive and _member_class(key) is _SCOPE_MEMBER_KEYS:
            return [
                _display_member(key, v, in_list=True)
                if not isinstance(v, dict | list)
                else _display_value(v, key, True)
                for v in value
            ]
        return [_display_value(v, key, below) for v in value]
    if isinstance(value, bool):
        return value
    if sensitive:
        return _fingerprint(value)
    if under_secret:
        return _display_member(key, value)
    return value


def _esc(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True)


# The summary after the arguments (994261aba3a0e4ee). The arguments are agent text of any
# size, so without it about 20k padding lines push the command past scrollback before the
# prompt. The summary is bounded: at most _TRAILER_KEYS top-level keys, each line cut at
# _TRAILER_COLUMNS. It is the one place the approver cuts text; the block above stays whole.
_TRAILER_COLUMNS = 160
_TRAILER_KEYS = 20
_LONG_BLOCK_LINES = 200
# One very long value is a few block lines but wraps to many terminal rows, so the warning
# also counts characters: 200 rows of 160 columns.
_LONG_BLOCK_CHARS = _LONG_BLOCK_LINES * _TRAILER_COLUMNS


def _cut(line: str) -> str:
    if len(line) <= _TRAILER_COLUMNS:
        return line
    return f"{line[:_TRAILER_COLUMNS]}... (+{len(line) - _TRAILER_COLUMNS} chars)"


def _trailer_value(key: str, value: Any) -> str:
    # Top-level keys only, so a nested "command" can't pose as the real one here.
    if isinstance(value, dict):
        return f"<object: {len(value)} keys>"
    if isinstance(value, list):
        return f"<list: {len(value)} items>"
    return _esc(_display_value(value, key))


def render_trailer(record: dict[str, Any], block: str) -> str:
    """The summary printed last, right above the prompt: tool, size, digest, top level.

    Every line is bounded: the tool comes from the pending record, which the agent can write.
    """
    arguments = record["arguments"]
    digest = _canonical_args_digest(arguments)
    block_lines = block.count("\n") + 1
    lines = ["---"]
    if block_lines > _LONG_BLOCK_LINES or len(block) > _LONG_BLOCK_CHARS:
        lines.append(
            f"WARNING: arguments span {block_lines} lines ({len(block)} chars); the command may "
            "have scrolled off. Read it with --pager before approving."
        )
    lines.append(_cut(f"tool:        {_esc(record['tool'])}"))
    lines.append(
        f"arguments:   {block_lines} lines, {len(arguments)} top-level keys, sha256 {digest[:16]}"
    )
    lines.append("top-level:")
    keys = sorted(arguments)
    for k in keys[:_TRAILER_KEYS]:
        lines.append(_cut(f"  {_esc(k)}: {_trailer_value(k, arguments[k])}"))
    if len(keys) > _TRAILER_KEYS:
        lines.append(f"  (+{len(keys) - _TRAILER_KEYS} more top-level keys; read with --pager)")
    return "\n".join(lines) + "\n"


def render_request(record: dict[str, Any]) -> str:
    """Terminal-safe rendering of what is about to be signed.

    json.dumps with ensure_ascii escapes every control character (ESC, CR,
    backspace) and every non-ASCII code point (bidi overrides, homoglyphs), so
    agent-supplied text cannot rewrite or disguise what the operator reads.

    The arguments are shown whole, never cut. ``render_trailer`` follows them, so the last
    thing above the prompt is a bounded summary, not agent padding. The summary is the only
    cut text (each line at 160 columns, marked with the count of characters cut).
    """
    args = json.dumps(
        _display_value(record["arguments"]), indent=2, sort_keys=True, ensure_ascii=True
    )
    return (
        f"agent:       {_esc(record['agent_id'])}\n"
        f"tool:        {_esc(record['tool'])}\n"
        f"approval id: {_esc(record['approval_id'])}\n"
        f"arguments:\n{args}\n" + render_trailer(record, args)
    )


# ``--pager``: the rendering in less before the prompt. LESSSECURE turns off less's shell
# escape, editor and log-file commands (the approver account can read the signing key),
# LESSHISTFILE=- keeps no history, and a fixed environment keeps LESSOPEN, LESSKEY and the
# like from the caller out. The text is already ensure_ascii, so -R passes no escape.
_PAGER_PATH = "/usr/bin:/bin"


def find_pager() -> str | None:
    return shutil.which("less", path=_PAGER_PATH)


def page(text: str, less: str) -> bool:
    """Show ``text`` in less. False when less could not run or exited non-zero."""
    env = {
        "PATH": _PAGER_PATH,
        "LESSSECURE": "1",
        "LESSHISTFILE": "-",
        "TERM": os.environ.get("TERM", "dumb"),
        "LANG": "C.UTF-8",
    }
    try:
        done = subprocess.run([less, "-R"], input=text, text=True, env=env, check=False)
    except OSError:
        return False
    return done.returncode == 0


def check_record(record: Any, approval_id: str, agent_id: str) -> str | None:
    """Return None if the pending record is internally consistent, else why not."""
    if not isinstance(record, dict):
        return "pending record is not an object"
    if record.get("approval_id") != approval_id:
        return "pending record approval_id does not match"
    if record.get("agent_id") != agent_id:
        return "pending record agent_id does not match the approval id"
    if not isinstance(record.get("tool"), str) or not record["tool"]:
        return "pending record has no tool"
    if "arguments" not in record or record["arguments"] is None:
        return (
            "pending record carries no canonical arguments (the agent's proxy is not running "
            "with hitl.signing enabled, or the arguments were unhashable)"
        )
    if not isinstance(record["arguments"], dict):
        return "pending record arguments are not an object"
    digest = _canonical_args_digest(record["arguments"])
    if record.get("args_sha256") != digest:
        return "stored args_sha256 does not match the stored arguments"
    if record.get("args_hash") != _short_args_hash(digest):
        return "stored args_hash does not match the stored arguments"
    return None


async def _mark_decided(client: Any, prefix: str, approval_id: str, err: Any) -> None:
    """So the broker's approve of this id answers already_decided, not expired.

    After the decision is written, and best-effort: losing it changes a status message
    the agent may read later, never the decision. A failure is reported, not swallowed
    (audit p5 F-06).
    """
    try:
        await client.set(
            prefix + _issued_key(approval_id), ISSUED_MARKER_DECIDED, ex=ISSUED_MARKER_GRACE_SECONDS
        )
    except Exception as e:
        print(
            f"warning: decided marker not written for {approval_id} "
            f"({type(e).__name__}); the decision stands",
            file=err,
        )


async def run(
    approval_id: str,
    *,
    deny: bool,
    client: Any,
    private_key: Any,
    confirm: Any,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
    pager: Callable[[str], bool] | None = None,
) -> int:
    agent_id = parse_approval_id(approval_id)
    if agent_id is None:
        print("error: malformed approval id", file=err)
        return EXIT_CONFIG
    prefix = _prefix(agent_id)
    pending_key = f"{prefix}hitl:{approval_id}"

    if deny:
        claimed = await client.getdel(pending_key)
        await client.delete(prefix + _otp_key(approval_id))
        if claimed is None:
            print("error: no pending approval with that id (expired or already decided)", file=err)
            return EXIT_NOT_FOUND
        # The broker cannot see this deny: the keys are removed from another uid and it
        # is not told. The tombstone is how its reconcile tells a deny from an expiry.
        # Written only after a successful claim, so it never marks a request that was
        # already gone. It authorises nothing; the worst a forged one does is relabel an
        # expiry as a deny in the audit trail.
        await client.set(
            prefix + deny_tombstone_key(approval_id), "1", ex=DENY_TOMBSTONE_TTL_SECONDS
        )
        await _mark_decided(client, prefix, approval_id, err)
        print(f"denied: {approval_id}", file=out)
        return EXIT_OK

    raw = await client.get(pending_key)
    if raw is None:
        print("error: no pending approval with that id (expired or already decided)", file=err)
        return EXIT_NOT_FOUND
    try:
        record = json.loads(raw)
    except json.JSONDecodeError:
        record = None
    problem = check_record(record, approval_id, agent_id)
    if problem is not None:
        print(f"refusing to sign: {problem}", file=err)
        return EXIT_MISMATCH

    rendering = render_request(record)
    if pager is not None and not pager(rendering):
        # Nothing says the operator saw the request: show it here instead, whole.
        print("warning: the pager failed; showing the whole request here", file=err)
        print(rendering, file=out)
    elif pager is not None:
        # The whole rendering in the pager; once it closes, the summary above the prompt.
        block = json.dumps(
            _display_value(record["arguments"]), indent=2, sort_keys=True, ensure_ascii=True
        )
        print(render_trailer(record, block), file=out)
    else:
        print(rendering, file=out)
    if not confirm("Approve? [y/N] "):
        print("not approved (request left pending; use --deny to drop it)", file=out)
        return EXIT_REFUSED

    statement = build_statement(
        agent_id=agent_id,
        approval_id=approval_id,
        tool=record["tool"],
        args_sha256=_canonical_args_digest(record["arguments"]),
    )
    value = sign_statement(private_key, statement)

    # Claim the pending record before writing the token, so one request yields
    # at most one approval even if two operators race.
    claimed = await client.getdel(pending_key)
    if claimed is None:
        print("error: request was decided or expired while you were reading it", file=err)
        return EXIT_NOT_FOUND
    if claimed != raw:
        print("refusing to sign: the pending record changed while you were reading it", file=err)
        return EXIT_MISMATCH
    await client.delete(prefix + _otp_key(approval_id))
    await client.set(
        prefix + _preapproval_key(record["tool"], record["args_hash"]),
        value,
        ex=MAX_LIFETIME_SECONDS,
    )
    await _mark_decided(client, prefix, approval_id, err)
    print(
        f"approved: {approval_id} — valid for {MAX_LIFETIME_SECONDS} s; "
        "the agent must retry the same call now",
        file=out,
    )
    return EXIT_OK


def _tty_confirm(prompt: str) -> bool:
    try:
        with open("/dev/tty") as tty_in:
            # Drop what was typed while the request printed: only an answer typed after
            # the prompt counts.
            with contextlib.suppress(termios.error, OSError, ValueError):
                termios.tcflush(tty_in.fileno(), termios.TCIFLUSH)
            sys.stdout.write(prompt)
            sys.stdout.flush()
            return tty_in.readline().strip().lower() in ("y", "yes")
    except OSError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scoped-mcp-approve",
        description="Approve (sign) or deny a pending scoped-mcp HITL request.",
    )
    parser.add_argument("approval_id", metavar="APPROVAL_ID")
    parser.add_argument("--deny", action="store_true", help="drop the request instead")
    parser.add_argument(
        "--pager",
        action="store_true",
        help="read the whole request in less before the prompt (for a long one)",
    )
    parser.add_argument("--config", type=Path, default=None, metavar="PATH")
    args = parser.parse_args(argv)

    # A human decision needs a human at a terminal. Reading the answer from
    # /dev/tty (not stdin) means piping "y" in does not count as one.
    if not args.deny and not (sys.stdin.isatty() and os.path.exists("/dev/tty")):
        print("error: scoped-mcp-approve must be run interactively in a terminal", file=sys.stderr)
        return EXIT_REFUSED

    less = None
    if args.pager and not args.deny:
        less = find_pager()
        if less is None:
            print(f"error: --pager needs less in {_PAGER_PATH}", file=sys.stderr)
            return EXIT_CONFIG

    try:
        cfg = load_config(args.config or _default_config_path())
        private_key = None if args.deny else load_private_key(cfg["private_key_path"])
    except SigningKeyError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_CONFIG

    try:
        import redis.asyncio as aioredis
    except ImportError:
        print("error: scoped-mcp[dragonfly] is required", file=sys.stderr)
        return EXIT_CONFIG

    async def _go() -> int:
        client = aioredis.from_url(cfg["state_url"], decode_responses=True)
        try:
            return await run(
                args.approval_id,
                deny=args.deny,
                client=client,
                private_key=private_key,
                confirm=_tty_confirm,
                pager=(lambda text: page(text, less)) if less else None,
            )
        finally:
            await client.aclose()

    return asyncio.run(_go())


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

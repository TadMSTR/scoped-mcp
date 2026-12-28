"""``scoped-mcp-approve`` — the signing approver for HITL requests.

Run by the operator, in a terminal, as an account that alone can read the
approver private key (typically via ``sudo -u <approver-account>``, which asks
for the operator's password). It is the only thing that can produce an approval
an agent with ``hitl.signing.mode: enforce`` will accept.

    scoped-mcp-approve <approval_id>          # show the request, ask, sign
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
   ``ssh_key`` only when its value is a public key, and under any name the encoded body of
   a PEM private-key block, with its BEGIN and END lines and the text around it shown;
   hidden, but still distinguishable; a dict or list under such a key is shown member
   by member, and every scalar below it is hidden too unless its own key is a
   plain one such as ``role`` and its value a short string with no space or colon),
   and every control or non-ASCII character
   escaped so the text cannot redraw the terminal — and asks ``Approve? [y/N]``.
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
import base64
import binascii
import hashlib
import json
import os
import pwd
import re
import sys
from pathlib import Path
from typing import Any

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
# Under any name, the encoded body of a PEM private-key block is hidden, and only that:
# the BEGIN and END lines, any armour headers and the text around the block are shown
# (_mask_private_keys).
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
# A private-key block's BEGIN line. The END line must repeat its label.
_PRIVATE_KEY_BEGIN_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY( BLOCK)?-----")
# Line breaks inside a block, real or written as escapes (a key pasted into an env file).
_PEM_LINE_BREAK_RE = re.compile(r"\r?\n|\\r\\n|\\n")
_PEM_HEADER_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*: ?\S.*")
_PEM_BASE64_LINE_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_PGP_CHECKSUM_RE = re.compile(r"=[A-Za-z0-9+/]{4}")
# The shortest private key in use, Ed25519 PKCS#8, is 48 bytes (64 characters).
_PEM_MIN_BODY_CHARS = 44
# Every line of an encoded body but the last has the format's line width (64 for PEM and
# PGP, 70 for OpenSSH). A shorter one is not a key body.
_PEM_MIN_LINE_CHARS = 60


def _pem_lines(text: str) -> list[tuple[int, int]]:
    """(start, end) of each line of ``text``, split on real and escaped line breaks."""
    lines, start = [], 0
    for m in _PEM_LINE_BREAK_RE.finditer(text):
        lines.append((start, m.start()))
        start = m.end()
    lines.append((start, len(text)))
    return lines


def _encoded_body_span(text: str, start: int, end: int, pgp: bool) -> tuple[int, int] | None:
    """Where in ``text[start:end]`` the encoded key lies, or None if that is not a key body.

    Armour headers (``Proc-Type:``, ``Version:``) come first and stay outside the span.
    After them every non-blank line must be base64 with no space, every line but the last
    at least ``_PEM_MIN_LINE_CHARS`` long, and the whole at least ``_PEM_MIN_BODY_CHARS``
    and decodable. A command or prose put between a BEGIN and an END line fails that, so
    it is shown: the requesting agent writes this text, and what it hides here the
    operator signs unseen.
    """
    first = last = None
    encoded: list[str] = []
    for line_start, line_end in _pem_lines(text[start:end]):
        raw = text[start + line_start : start + line_end]
        line = raw.strip()
        if not line:
            continue
        if first is None and _PEM_HEADER_RE.fullmatch(line):
            continue
        if not (_PEM_BASE64_LINE_RE.fullmatch(line) or (pgp and _PGP_CHECKSUM_RE.fullmatch(line))):
            return None
        lead = len(raw) - len(raw.lstrip())
        if first is None:
            first = start + line_start + lead
        last = start + line_start + lead + len(line)
        encoded.append(line)
    if first is None or last is None:
        return None
    if pgp and _PGP_CHECKSUM_RE.fullmatch(encoded[-1]):
        encoded.pop()
    if not encoded or any(len(line) < _PEM_MIN_LINE_CHARS for line in encoded[:-1]):
        return None
    body = "".join(encoded)
    if len(body) < _PEM_MIN_BODY_CHARS:
        return None
    try:
        base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return None
    return first, last


def _private_key_spans(text: str) -> list[tuple[int, int]]:
    """The encoded bodies of the private-key blocks in ``text``, in order.

    A body ends at the next ``-----``, which no base64 line contains: there the block's END
    line must start, or it is not a key. A block with no ``-----`` after its BEGIN line (a
    truncated paste) runs to the end of the text, and is a key body only if all of that text
    is one. Each body is read once, so the scan is linear in the text: the agent writes it,
    and a rescan per marker would make many markers quadratic on the operator's terminal.
    """
    spans: list[tuple[int, int]] = []
    pos = 0
    while (m := _PRIVATE_KEY_BEGIN_RE.search(text, pos)) is not None:
        end_line = "-----END " + m.group(0)[len("-----BEGIN ") :]
        stop = text.find("-----", m.end())
        if stop == -1:
            span = _encoded_body_span(text, m.end(), len(text), pgp=m.group(1) is not None)
            if span is not None:
                spans.append(span)
            break
        if text.startswith(end_line, stop):
            span = _encoded_body_span(text, m.end(), stop, pgp=m.group(1) is not None)
            if span is not None:
                spans.append(span)
                pos = stop + len(end_line)
                continue
        pos = stop
    return spans


def _mask_private_keys(text: str) -> str:
    """``text`` with each private key's encoded body replaced by its fingerprint."""
    spans = _private_key_spans(text)
    if not spans:
        return text
    out, pos = [], 0
    for start, end in spans:
        out.append(text[pos:start])
        out.append(_fingerprint(text[start:end]))
        pos = end
    out.append(text[pos:])
    return "".join(out)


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


def _approver_hides_value(key: str, value: Any) -> bool:
    """Whether the signing display shows ``value`` under ``key`` as a fingerprint."""
    if isinstance(value, bool):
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

    A container under a credential name is shown member by member, never hidden
    whole, so its structure stays readable. Every scalar below that key is hidden,
    however deep, unless its own key is in ``_PLAIN_MEMBER_KEYS`` and its value is a
    short, token-free string: ``auth: {"role": "admin", "basic": ...}`` shows the role and
    hides the rest, ``auth: {"scheme": "Basic <b64>"}`` hides the scheme's value, and
    ``password: {"value": ...}`` hides the value. A list's members take the list's key, and
    a list the key hides passes that on: under a plural name a number is shown on its own
    (a count) but hidden as a member of the list (``secrets: [482913]``).
    """
    sensitive = _approver_hides_value(key, value)
    if isinstance(value, dict):
        return {k: _display_value(v, k, under_secret or sensitive) for k, v in value.items()}
    if isinstance(value, list):
        return [_display_value(v, key, under_secret or sensitive) for v in value]
    if isinstance(value, bool):
        return value
    if sensitive or (under_secret and not _plain_member(key, value)):
        return _fingerprint(value)
    if isinstance(value, str):
        return _mask_private_keys(value)
    return value


def render_request(record: dict[str, Any]) -> str:
    """Terminal-safe rendering of what is about to be signed.

    json.dumps with ensure_ascii escapes every control character (ESC, CR,
    backspace) and every non-ASCII code point (bidi overrides, homoglyphs), so
    agent-supplied text cannot rewrite or disguise what the operator reads.
    """
    esc = lambda s: json.dumps(s, ensure_ascii=True)  # noqa: E731
    args = json.dumps(
        _display_value(record["arguments"]), indent=2, sort_keys=True, ensure_ascii=True
    )
    return (
        f"agent:       {esc(record['agent_id'])}\n"
        f"tool:        {esc(record['tool'])}\n"
        f"approval id: {esc(record['approval_id'])}\n"
        f"arguments:\n{args}\n"
    )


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

    print(render_request(record), file=out)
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
    parser.add_argument("--config", type=Path, default=None, metavar="PATH")
    args = parser.parse_args(argv)

    # A human decision needs a human at a terminal. Reading the answer from
    # /dev/tty (not stdin) means piping "y" in does not count as one.
    if not args.deny and not (sys.stdin.isatty() and os.path.exists("/dev/tty")):
        print("error: scoped-mcp-approve must be run interactively in a terminal", file=sys.stderr)
        return EXIT_REFUSED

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
            )
        finally:
            await client.aclose()

    return asyncio.run(_go())


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

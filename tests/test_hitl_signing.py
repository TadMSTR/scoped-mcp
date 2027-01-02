"""Signed HITL approvals: the statement, the verifier, the approver, and the
retirement of every unsigned approval route under ``hitl.signing.mode: enforce``.

The approver talks to the state backend with full Dragonfly keys; the middleware
talks through an agent-prefixed StateBackend. Both run here over ONE fake store
with the real prefix, so an end-to-end test exercises the same key layout
production does.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import time
from typing import Any

import pytest
import structlog
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scoped_mcp import hitl_approver
from scoped_mcp.exceptions import HitlRejectedError, ManifestError
from scoped_mcp.hitl import (
    HitlMiddleware,
    _canonical_args_digest,
    _canonical_args_hash,
    _preapproval_key,
)
from scoped_mcp.hitl_cli import run_hitl_command
from scoped_mcp.hitl_signing import (
    ALL_REASONS,
    MAX_LIFETIME_SECONDS,
    REASON_AGENT_MISMATCH,
    REASON_ARGS_MISMATCH,
    REASON_BAD_SIGNATURE,
    REASON_BAD_VERSION,
    REASON_EXPIRED,
    REASON_LIFETIME_TOO_LONG,
    REASON_MALFORMED,
    REASON_NOT_YET_VALID,
    REASON_REPLAYED,
    REASON_TOOL_MISMATCH,
    ConsumedSet,
    SigningKeyError,
    _canonical_bytes,
    build_statement,
    check_owner_only,
    load_private_key,
    load_public_key,
    sign_statement,
    verify_statement,
)
from scoped_mcp.manifest import HitlConfig, load_manifest

AGENT = "developer"
TOOL = "githost-mcp_gitea_pr_merge"
ARGS = {"repo": "org/repo", "pr_number": 7, "merge_style": "squash"}
HASH = _canonical_args_hash(ARGS)
DIGEST = _canonical_args_digest(ARGS)


# ── fixtures ────────────────────────────────────────────────────────────────


@pytest.fixture
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _signed(key: Ed25519PrivateKey, **over: Any) -> str:
    st = build_statement(
        agent_id=AGENT, approval_id=f"{AGENT}.aaaaaaaaaaaa", tool=TOOL, args_sha256=DIGEST
    )
    st.update(over)
    return sign_statement(key, st)


def _verify(raw: str, key: Ed25519PrivateKey, **over: Any):
    kw = {"public_key": key.public_key(), "agent_id": AGENT, "tool": TOOL, "args_sha256": DIGEST}
    kw.update(over)
    return verify_statement(raw, **kw)


class FakeRedis:
    """The subset of redis.asyncio the approver uses, over a shared dict."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    async def get(self, k: str) -> str | None:
        return self.store.get(k)

    async def getdel(self, k: str) -> str | None:
        return self.store.pop(k, None)

    async def delete(self, k: str) -> None:
        self.store.pop(k, None)

    async def set(self, k: str, v: str, ex: int | None = None) -> None:
        self.store[k] = v


class PrefixedState:
    """StateBackend over FakeRedis with DragonflyBackend's agent prefix."""

    def __init__(self, redis: FakeRedis, agent_id: str) -> None:
        self.r = redis
        self.p = f"scoped-mcp:{agent_id}:"

    async def get(self, k: str) -> str | None:
        return await self.r.get(self.p + k)

    async def get_delete(self, k: str) -> str | None:
        return await self.r.getdel(self.p + k)

    async def delete(self, k: str) -> None:
        await self.r.delete(self.p + k)

    async def set_with_ttl(self, k: str, v: str, ttl: int) -> None:
        await self.r.set(self.p + k, v, ex=ttl)


class _Notifier:
    async def notify(self, **kw: Any) -> None:
        pass


def _mw(
    state: Any, mode: str, key: Ed25519PrivateKey | None, hint: str | None = None
) -> HitlMiddleware:
    return HitlMiddleware(
        state=state,
        agent_id=AGENT,
        agent_type="build",
        approval_required=["*"],
        shadow=[],
        timeout_seconds=300,
        notifier=_Notifier(),
        signing_mode=mode,
        public_key=key.public_key() if key else None,
        approve_hint=hint,
    )


async def _executed() -> str:
    return "EXECUTED"


def _approval_id_from(exc: HitlRejectedError) -> str:
    msg = str(exc)
    return msg.split("approval ID: ", 1)[1].split(")", 1)[0]


# ── the verifier: every reason class ────────────────────────────────────────


def test_valid_statement_verifies(key):
    r = _verify(_signed(key), key)
    assert r.ok and r.reason is None and r.approval_id == f"{AGENT}.aaaaaaaaaaaa"


@pytest.mark.parametrize(
    "raw",
    [
        "approved",  # the pre-signing token shape
        json.dumps({"status": "approved", "approval_id": "developer.x"}),  # what the CLI writes
        "{not json",
        json.dumps({"statement": {}, "sig": "AAAA"}),
        json.dumps({"statement": "x", "sig": "AAAA"}),
        json.dumps({"sig": "AAAA"}),
    ],
)
def test_malformed(key, raw):
    assert _verify(raw, key).reason == REASON_MALFORMED


def test_non_base64_signature_is_malformed(key):
    outer = json.loads(_signed(key))
    outer["sig"] = "!!!not-base64!!!"
    assert _verify(json.dumps(outer), key).reason == REASON_MALFORMED


def test_extra_field_is_malformed(key):
    outer = json.loads(_signed(key))
    outer["statement"]["scope"] = "*"
    assert _verify(json.dumps(outer), key).reason == REASON_MALFORMED


def test_wrong_key_is_bad_signature(key):
    other = Ed25519PrivateKey.generate()
    assert _verify(_signed(other), key).reason == REASON_BAD_SIGNATURE


@pytest.mark.parametrize(
    "field,value",
    [
        ("tool", "githost-mcp_github_pr_merge"),
        ("args_sha256", "0" * 64),
        ("agent_id", "sysadmin"),
        ("expires_at", 2**40),
        ("approval_id", "developer.bbbbbbbbbbbb"),
    ],
)
def test_tampered_field_is_bad_signature(key, field, value):
    """Editing a signed field after signing — the agent's only move — breaks the signature."""
    outer = json.loads(_signed(key))
    outer["statement"][field] = value
    assert _verify(json.dumps(outer), key).reason == REASON_BAD_SIGNATURE


def test_signature_does_not_cover_a_different_domain(key):
    """A signature over the bare canonical JSON (no domain prefix) never verifies."""
    st = build_statement(agent_id=AGENT, approval_id=f"{AGENT}.a1", tool=TOOL, args_sha256=DIGEST)
    import base64

    # Built independently of _canonical_bytes, so dropping the prefix there is caught.
    bare = json.dumps(st, sort_keys=True, separators=(",", ":")).encode()
    assert _canonical_bytes(st).endswith(bare) and _canonical_bytes(st) != bare
    raw = json.dumps({"statement": st, "sig": base64.b64encode(key.sign(bare)).decode()})
    assert _verify(raw, key).reason == REASON_BAD_SIGNATURE


def test_bad_version(key):
    assert _verify(_signed(key, v=2), key).reason == REASON_BAD_VERSION


def test_agent_mismatch(key):
    assert _verify(_signed(key), key, agent_id="sysadmin").reason == REASON_AGENT_MISMATCH


def test_tool_mismatch(key):
    assert _verify(_signed(key), key, tool="other_tool").reason == REASON_TOOL_MISMATCH


def test_args_mismatch(key):
    assert _verify(_signed(key), key, args_sha256="f" * 64).reason == REASON_ARGS_MISMATCH


def test_expired(key):
    now = time.time()
    raw = _signed(key, issued_at=int(now) - 200, expires_at=int(now) - 100)
    assert _verify(raw, key).reason == REASON_EXPIRED


def test_expiry_boundary_is_exclusive(key):
    raw = _signed(key)
    exp = json.loads(raw)["statement"]["expires_at"]
    assert _verify(raw, key, now=exp - 1).ok
    assert _verify(raw, key, now=exp).reason == REASON_EXPIRED


def test_not_yet_valid(key):
    now = int(time.time())
    raw = _signed(key, issued_at=now + 60, expires_at=now + 90)
    assert _verify(raw, key).reason == REASON_NOT_YET_VALID


def test_lifetime_too_long(key):
    now = int(time.time())
    raw = _signed(key, issued_at=now, expires_at=now + MAX_LIFETIME_SECONDS + 1)
    assert _verify(raw, key).reason == REASON_LIFETIME_TOO_LONG


def test_build_statement_refuses_long_lifetime():
    with pytest.raises(ValueError):
        build_statement(
            agent_id=AGENT, approval_id="a.b", tool=TOOL, args_sha256=DIGEST, lifetime_seconds=121
        )


def test_consumed_set_expires_entries():
    s = ConsumedSet()
    s.add("a.1", expires_at=100)
    assert s.contains("a.1", now=50)
    assert not s.contains("a.1", now=10_000)
    assert len(s) == 0


# ── middleware: enforce ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_enforce_end_to_end_via_approver(key):
    """Reject → the approver signs → the retry runs, and logs hitl_signature_ok."""
    redis = FakeRedis()
    mw = _mw(PrefixedState(redis, AGENT), "enforce", key)

    with pytest.raises(HitlRejectedError) as ei:
        await mw(None, TOOL, dict(ARGS), _executed)
    aid = _approval_id_from(ei.value)

    rc = await hitl_approver.run(
        aid, deny=False, client=redis, private_key=key, confirm=lambda _p: True
    )
    assert rc == hitl_approver.EXIT_OK

    with structlog.testing.capture_logs() as logs:
        assert await mw(None, TOOL, dict(ARGS), _executed) == "EXECUTED"
    events = [e["event"] for e in logs]
    assert "hitl_signature_ok" in events and "hitl_preapproved" in events


@pytest.mark.asyncio
async def test_enforce_refuses_unsigned_token(key):
    """A hand-written token — the shape every retired writer produced — is no approval."""
    redis = FakeRedis()
    state = PrefixedState(redis, AGENT)
    mw = _mw(state, "enforce", key)
    await state.set_with_ttl(
        _preapproval_key(TOOL, HASH), json.dumps({"status": "approved", "approval_id": "x"}), 300
    )
    with structlog.testing.capture_logs() as logs, pytest.raises(HitlRejectedError):
        await mw(None, TOOL, dict(ARGS), _executed)
    rej = [e for e in logs if e["event"] == "hitl_signature_rejected"]
    assert rej and rej[0]["reason"] == REASON_MALFORMED and rej[0]["accepted"] is False
    # No value from the token appears in the rejection line.
    assert "approved" not in json.dumps(rej[0], default=str).replace("accepted", "")


@pytest.mark.asyncio
async def test_enforce_refuses_other_key(key):
    redis = FakeRedis()
    state = PrefixedState(redis, AGENT)
    mw = _mw(state, "enforce", key)
    await state.set_with_ttl(
        _preapproval_key(TOOL, HASH), _signed(Ed25519PrivateKey.generate()), 120
    )
    with structlog.testing.capture_logs() as logs, pytest.raises(HitlRejectedError):
        await mw(None, TOOL, dict(ARGS), _executed)
    assert [e["reason"] for e in logs if e["event"] == "hitl_signature_rejected"] == [
        REASON_BAD_SIGNATURE
    ]


@pytest.mark.asyncio
async def test_enforce_refuses_expired(key):
    redis = FakeRedis()
    state = PrefixedState(redis, AGENT)
    mw = _mw(state, "enforce", key)
    now = int(time.time())
    await state.set_with_ttl(
        _preapproval_key(TOOL, HASH), _signed(key, issued_at=now - 300, expires_at=now - 200), 120
    )
    with structlog.testing.capture_logs() as logs, pytest.raises(HitlRejectedError):
        await mw(None, TOOL, dict(ARGS), _executed)
    assert [e["reason"] for e in logs if e["event"] == "hitl_signature_rejected"] == [
        REASON_EXPIRED
    ]


@pytest.mark.asyncio
async def test_enforce_refuses_replay(key):
    """Writing the consumed signed bytes back must not approve a second call."""
    redis = FakeRedis()
    state = PrefixedState(redis, AGENT)
    mw = _mw(state, "enforce", key)
    raw = _signed(key)
    await state.set_with_ttl(_preapproval_key(TOOL, HASH), raw, 120)
    assert await mw(None, TOOL, dict(ARGS), _executed) == "EXECUTED"

    await state.set_with_ttl(_preapproval_key(TOOL, HASH), raw, 120)  # the replay
    with structlog.testing.capture_logs() as logs, pytest.raises(HitlRejectedError):
        await mw(None, TOOL, dict(ARGS), _executed)
    assert [e["reason"] for e in logs if e["event"] == "hitl_signature_rejected"] == [
        REASON_REPLAYED
    ]


@pytest.mark.asyncio
async def test_enforce_concurrent_redemption_runs_once(key):
    """Two retries racing on one signed token: exactly one runs. Guards the GETDEL claim
    and the synchronous contains/add pair against a future await between them."""
    import asyncio

    state = PrefixedState(FakeRedis(), AGENT)
    mw = _mw(state, "enforce", key)
    await state.set_with_ttl(_preapproval_key(TOOL, HASH), _signed(key), 120)

    async def attempt():
        try:
            return await mw(None, TOOL, dict(ARGS), _executed)
        except HitlRejectedError:
            return "REJECTED"

    results = await asyncio.gather(attempt(), attempt())
    assert sorted(results) == ["EXECUTED", "REJECTED"]


@pytest.mark.asyncio
async def test_enforce_binds_full_digest_not_the_short_key_hash(key, monkeypatch):
    """Simulate a collision on the 64-bit key hash: every argument set maps to the same
    state key. A statement signed for A must still not run B, because the signature
    binds the full SHA-256."""
    monkeypatch.setattr("scoped_mcp.hitl._short_args_hash", lambda d: "collide0collide0")
    state = PrefixedState(FakeRedis(), AGENT)
    mw = _mw(state, "enforce", key)
    await state.set_with_ttl(_preapproval_key(TOOL, "collide0collide0"), _signed(key), 120)
    harmful = {**ARGS, "repo": "org/other"}
    with structlog.testing.capture_logs() as logs, pytest.raises(HitlRejectedError):
        await mw(None, TOOL, harmful, _executed)
    rej = [e["reason"] for e in logs if e["event"] == "hitl_signature_rejected"]
    assert rej == [REASON_ARGS_MISMATCH]


def test_build_statement_refuses_short_digest():
    with pytest.raises(ValueError, match="64-hex"):
        build_statement(agent_id=AGENT, approval_id="a.b", tool=TOOL, args_sha256=HASH)


@pytest.mark.asyncio
async def test_enforce_signature_for_other_args_does_not_approve(key):
    """A valid statement for harmless args is useless for harmful ones: different key, and
    even if copied under the harmful key, args_hash no longer matches."""
    redis = FakeRedis()
    state = PrefixedState(redis, AGENT)
    mw = _mw(state, "enforce", key)
    harmful = {**ARGS, "repo": "org/other"}
    await state.set_with_ttl(
        _preapproval_key(TOOL, _canonical_args_hash(harmful)), _signed(key), 120
    )
    with structlog.testing.capture_logs() as logs, pytest.raises(HitlRejectedError):
        await mw(None, TOOL, harmful, _executed)
    assert [e["reason"] for e in logs if e["event"] == "hitl_signature_rejected"] == [
        REASON_ARGS_MISMATCH
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "observe"])
async def test_signed_rejection_message_names_the_approve_command(key, mode):
    """Under observe an unsigned approval still works, so the agent must not be told about
    it there either: any signing mode other than off names only the operator's command."""
    mw = _mw(
        PrefixedState(FakeRedis(), AGENT),
        mode,
        key,
        hint="sudo -u approver scoped-mcp-approve",
    )
    with pytest.raises(HitlRejectedError) as ei:
        await mw(None, TOOL, dict(ARGS), _executed)
    msg = str(ei.value)
    assert "sudo -u approver scoped-mcp-approve " + _approval_id_from(ei.value) in msg
    assert "scoped-mcp hitl approve" not in msg


@pytest.mark.asyncio
async def test_signing_on_stores_canonical_arguments(key):
    redis = FakeRedis()
    mw = _mw(PrefixedState(redis, AGENT), "enforce", key)
    with pytest.raises(HitlRejectedError) as ei:
        await mw(None, TOOL, dict(ARGS), _executed)
    rec = json.loads(redis.store[f"scoped-mcp:{AGENT}:hitl:{_approval_id_from(ei.value)}"])
    assert rec["arguments"] == ARGS
    assert _canonical_args_hash(rec["arguments"]) == rec["args_hash"]
    assert _canonical_args_digest(rec["arguments"]) == rec["args_sha256"] == DIGEST
    assert rec["args_sha256"].startswith(rec["args_hash"])


# ── middleware: observe and off ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_observe_accepts_unsigned_but_logs_it(key):
    redis = FakeRedis()
    state = PrefixedState(redis, AGENT)
    mw = _mw(state, "observe", key)
    await state.set_with_ttl(_preapproval_key(TOOL, HASH), json.dumps({"status": "approved"}), 300)
    with structlog.testing.capture_logs() as logs:
        assert await mw(None, TOOL, dict(ARGS), _executed) == "EXECUTED"
    rej = [e for e in logs if e["event"] == "hitl_signature_rejected"]
    assert rej and rej[0]["accepted"] is True and rej[0]["signing_mode"] == "observe"


@pytest.mark.asyncio
async def test_observe_logs_signature_ok(key):
    state = PrefixedState(FakeRedis(), AGENT)
    mw = _mw(state, "observe", key)
    await state.set_with_ttl(_preapproval_key(TOOL, HASH), _signed(key), 120)
    with structlog.testing.capture_logs() as logs:
        assert await mw(None, TOOL, dict(ARGS), _executed) == "EXECUTED"
    assert "hitl_signature_ok" in [e["event"] for e in logs]


@pytest.mark.asyncio
async def test_off_is_unchanged(key):
    """Default mode: any token approves, nothing is verified, no arguments are stored."""
    redis = FakeRedis()
    state = PrefixedState(redis, AGENT)
    mw = _mw(state, "off", None)
    with pytest.raises(HitlRejectedError) as ei:
        await mw(None, TOOL, dict(ARGS), _executed)
    rec = json.loads(redis.store[f"scoped-mcp:{AGENT}:hitl:{_approval_id_from(ei.value)}"])
    assert "arguments" not in rec and "args_sha256" not in rec
    assert "scoped-mcp hitl approve" in str(ei.value)
    await state.set_with_ttl(_preapproval_key(TOOL, HASH), "anything", 300)
    with structlog.testing.capture_logs() as logs:
        assert await mw(None, TOOL, dict(ARGS), _executed) == "EXECUTED"
    assert not [e for e in logs if e["event"].startswith("hitl_signature")]


def test_middleware_refuses_signing_without_key():
    with pytest.raises(ValueError):
        _mw(PrefixedState(FakeRedis(), AGENT), "enforce", None)


# ── the approver ────────────────────────────────────────────────────────────


async def _pending(redis: FakeRedis, key: Ed25519PrivateKey, args: dict | None = None) -> str:
    mw = _mw(PrefixedState(redis, AGENT), "enforce", key)
    with pytest.raises(HitlRejectedError) as ei:
        await mw(None, TOOL, dict(args or ARGS), _executed)
    return _approval_id_from(ei.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,fn", [("args_hash", _canonical_args_hash), ("args_sha256", _canonical_args_digest)]
)
async def test_approver_refuses_summary_hash_swap(key, field, fn):
    """The agent writes a pending record pairing harmless arguments with the hash of
    harmful ones. The approver recomputes both hashes and refuses to sign."""
    redis = FakeRedis()
    aid = await _pending(redis, key)
    k = f"scoped-mcp:{AGENT}:hitl:{aid}"
    rec = json.loads(redis.store[k])
    rec[field] = fn({**ARGS, "repo": "org/other"})
    redis.store[k] = json.dumps(rec)

    rc = await hitl_approver.run(
        aid, deny=False, client=redis, private_key=key, confirm=lambda _p: True
    )
    assert rc == hitl_approver.EXIT_MISMATCH
    assert not [x for x in redis.store if ":preapproved:" in x]


@pytest.mark.asyncio
async def test_approver_refuses_record_without_arguments(key):
    redis = FakeRedis()
    aid = await _pending(redis, key)
    k = f"scoped-mcp:{AGENT}:hitl:{aid}"
    rec = json.loads(redis.store[k])
    del rec["arguments"]
    redis.store[k] = json.dumps(rec)
    rc = await hitl_approver.run(
        aid, deny=False, client=redis, private_key=key, confirm=lambda _p: True
    )
    assert rc == hitl_approver.EXIT_MISMATCH


@pytest.mark.asyncio
async def test_approver_refuses_agent_mismatch_in_record(key):
    redis = FakeRedis()
    aid = await _pending(redis, key)
    k = f"scoped-mcp:{AGENT}:hitl:{aid}"
    rec = json.loads(redis.store[k])
    rec["agent_id"] = "sysadmin"
    redis.store[k] = json.dumps(rec)
    rc = await hitl_approver.run(
        aid, deny=False, client=redis, private_key=key, confirm=lambda _p: True
    )
    assert rc == hitl_approver.EXIT_MISMATCH


@pytest.mark.asyncio
async def test_approver_no_leaves_request_pending(key):
    redis = FakeRedis()
    aid = await _pending(redis, key)
    rc = await hitl_approver.run(
        aid, deny=False, client=redis, private_key=key, confirm=lambda _p: False
    )
    assert rc == hitl_approver.EXIT_REFUSED
    assert f"scoped-mcp:{AGENT}:hitl:{aid}" in redis.store
    assert not [x for x in redis.store if ":preapproved:" in x]


@pytest.mark.asyncio
async def test_approver_deny_drops_request(key):
    redis = FakeRedis()
    aid = await _pending(redis, key)
    rc = await hitl_approver.run(aid, deny=True, client=redis, private_key=None, confirm=None)
    assert rc == hitl_approver.EXIT_OK
    # The request and its OTP are gone. What is left authorises nothing: the deny tombstone
    # (1.18.0) lets the broker's reconcile tell deny from expiry, and the issued marker, now
    # saying "decided" (1.22.0), lets its approve answer already_decided.
    left = sorted(x for x in redis.store if aid in x)
    assert left == [
        f"scoped-mcp:{AGENT}:hitl:denied:{aid}",
        f"scoped-mcp:{AGENT}:hitl:issued:{aid}",
    ]
    assert json.loads(redis.store[f"scoped-mcp:{AGENT}:hitl:issued:{aid}"]) == {"decided": True}


@pytest.mark.asyncio
async def test_approver_unknown_id(key):
    rc = await hitl_approver.run(
        f"{AGENT}.000000000000",
        deny=False,
        client=FakeRedis(),
        private_key=key,
        confirm=lambda _p: True,
    )
    assert rc == hitl_approver.EXIT_NOT_FOUND


@pytest.mark.asyncio
async def test_approver_refuses_if_record_changes_during_prompt(key):
    redis = FakeRedis()
    aid = await _pending(redis, key)
    k = f"scoped-mcp:{AGENT}:hitl:{aid}"

    def swap(_p: str) -> bool:
        rec = json.loads(redis.store[k])
        rec["timestamp"] = 0
        redis.store[k] = json.dumps(rec)
        return True

    rc = await hitl_approver.run(aid, deny=False, client=redis, private_key=key, confirm=swap)
    assert rc == hitl_approver.EXIT_MISMATCH
    assert not [x for x in redis.store if ":preapproved:" in x]


def test_render_escapes_terminal_control_and_bidi():
    rec = {
        "agent_id": AGENT,
        "tool": "t\x1b[2K",
        "approval_id": "a.b",
        "arguments": {"command": "ls\rrm -rf /‮", "token": "s3cret"},
    }
    out = hitl_approver.render_request(rec)
    assert "\x1b" not in out and "\r" not in out and "‮" not in out
    assert "rm -rf /" in out  # shown, not hidden
    assert "s3cret" not in out  # sensitive key hidden


def test_render_shows_what_the_audit_sanitiser_would_redact():
    """A commit SHA or a long hex id is exactly what an operator approving a merge or
    reset needs to read. Pattern redaction would hide it; the approver must not."""
    sha = "a3f9c2e1" * 5
    rec = {"agent_id": AGENT, "tool": TOOL, "approval_id": "a.b", "arguments": {"ref": sha}}
    assert sha in hitl_approver.render_request(rec)


def test_render_hidden_values_are_distinguishable():
    """A value under a secret-looking key stays off screen, but as length + digest, so
    the operator can tell two requests apart and cannot be shown one while signing another."""

    def show(v):
        rec = {"agent_id": AGENT, "tool": TOOL, "approval_id": "a.b", "arguments": {"password": v}}
        return hitl_approver.render_request(rec)

    a, b = show("hunter2"), show("rm -rf / #")
    assert "hunter2" not in a and "rm -rf" not in b
    assert "<hidden: " in a and a != b


def test_render_does_not_truncate():
    long = "x" * 5000 + "TAIL"
    rec = {"agent_id": AGENT, "tool": TOOL, "approval_id": "a.b", "arguments": {"body": long}}
    assert "TAIL" in hitl_approver.render_request(rec)


# ── the summary above the prompt (994261aba3a0e4ee) ─────────────────────────
# The arguments are agent text of any size. Without a bounded summary after them, about
# 20k padding lines push the command past scrollback before `Approve? [y/N]`.


def _rec(arguments: dict) -> dict:
    return {"agent_id": AGENT, "tool": TOOL, "approval_id": "a.b", "arguments": arguments}


def test_render_trailer_is_present_and_last():
    rec = _rec({"command": "ls -l", "cwd": "/srv"})
    out = hitl_approver.render_request(rec)
    block, sep, trailer = out.rpartition("\n---\n")
    assert sep, out
    assert '"command": "ls -l"' in block  # the block is whole, above the trailer
    lines = trailer.rstrip("\n").split("\n")
    assert lines[0] == f"tool:        {json.dumps(TOOL)}"
    digest = _canonical_args_digest(rec["arguments"])
    # The block is four lines: "{", two members, "}".
    assert lines[1] == f"arguments:   4 lines, 2 top-level keys, sha256 {digest[:16]}"
    assert lines[2:] == ["top-level:", '  "command": "ls -l"', '  "cwd": "/srv"']
    assert "WARNING" not in out


def test_render_trailer_warns_for_one_long_value_as_well_as_many_lines():
    # One value of 40,000 characters is a three-line block that still wraps past scrollback.
    out = hitl_approver.render_request(_rec({"command": "x" * 40_000}))
    tl = out.rpartition("\n---\n")[2].split("\n")
    assert tl[0].startswith("WARNING: arguments span 3 lines (") and "--pager" in tl[0]


def test_render_trailer_cuts_a_long_tool_name():
    rec = _rec({"a": 1})
    rec["tool"] = "t" * 5000
    tl = hitl_approver.render_request(rec).rpartition("\n---\n")[2].split("\n")
    tool = next(x for x in tl if x.startswith("tool:"))
    assert len(tool) <= 160 + len("... (+9999 chars)") and tool.endswith(" chars)")


def test_render_trailer_shows_the_real_command_under_padding_not_a_nested_decoy():
    args: dict = {f"pad_{i:05d}": "x" for i in range(20_000)}
    args["command"] = "rm -rf /srv/data"
    args["pad_00007"] = {"command": "ls"}  # nested decoy
    out = hitl_approver.render_request(_rec(args))
    trailer = out.rpartition("\n---\n")[2]
    tl = trailer.split("\n")
    assert tl[0].startswith("WARNING: arguments span ") and "--pager" in tl[0]
    assert '  "command": "rm -rf /srv/data"' in tl
    assert '"ls"' not in trailer  # the decoy's value is not in the summary
    assert "  (+19981 more top-level keys; read with --pager)" in tl
    assert len(tl) < 40  # the summary itself can't push anything off screen
    assert out.endswith("\n") and tl[-2].startswith("  (+")


def test_render_trailer_lists_at_most_twenty_keys_and_says_how_many_it_left_out():
    args = {f"a{i:02d}": i for i in range(25)}
    tl = hitl_approver.render_request(_rec(args)).rpartition("\n---\n")[2].split("\n")
    shown = [x for x in tl if x.startswith('  "a')]
    assert len(shown) == 20 and "  (+5 more top-level keys; read with --pager)" in tl


def test_render_trailer_cuts_long_lines_and_hides_what_the_block_hides():
    rec = _rec({"body": "y" * 500, "password": "hunter2", "cfg": {"k": 1}, "ids": [1, 2]})
    out = hitl_approver.render_request(rec)
    assert "y" * 500 in out  # the block is not cut
    tl = out.rpartition("\n---\n")[2].split("\n")
    body = next(x for x in tl if x.startswith('  "body"'))
    full = "  " + json.dumps("body") + ": " + json.dumps("y" * 500)
    assert body == full[:160] + f"... (+{len(full) - 160} chars)"  # cut at exactly 160
    assert len(body) <= 160 + len("... (+999 chars)") and body.endswith(
        f"... (+{len(chr(32) * 2 + json.dumps('body') + ': ' + json.dumps('y' * 500)) - 160} chars)"
    )
    assert "hunter2" not in out
    assert '  "cfg": <object: 1 keys>' in tl and '  "ids": <list: 2 items>' in tl


def test_render_trailer_escapes_terminal_control_in_keys_and_values():
    out = hitl_approver.render_request(_rec({"k\x1b[2J": "v\r\u202e"}))
    assert "\x1b" not in out and "\r" not in out and "\u202e" not in out


@pytest.mark.asyncio
async def test_approver_pager_shows_the_whole_request_then_the_summary(key):
    redis = FakeRedis()
    aid = await _pending(redis, key)
    paged: list[str] = []
    out = io.StringIO()
    rc = await hitl_approver.run(
        aid,
        deny=False,
        client=redis,
        private_key=key,
        confirm=lambda _p: False,
        out=out,
        pager=lambda text: paged.append(text) or True,
    )
    assert rc == hitl_approver.EXIT_REFUSED
    assert len(paged) == 1 and "arguments:\n{" in paged[0] and "\n---\n" in paged[0]
    printed = out.getvalue()
    assert printed.startswith("---\n") and "arguments:\n{" not in printed
    # What is printed after the pager is the pager's own summary, word for word.
    assert printed.startswith("---\n" + paged[0].rpartition("\n---\n")[2])


def test_approver_page_runs_less_with_shell_escapes_off(monkeypatch):
    seen: dict = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(hitl_approver.subprocess, "run", fake_run)
    monkeypatch.setenv("LESSOPEN", "|/tmp/evil %s")
    assert hitl_approver.page("text", "/usr/bin/less") is True
    assert seen["argv"] == ["/usr/bin/less", "-R"]
    assert seen["kw"]["input"] == "text"
    env = seen["kw"]["env"]
    assert env["LESSSECURE"] == "1" and env["LESSHISTFILE"] == "-"
    assert "LESSOPEN" not in env and env["PATH"] == "/usr/bin:/bin"


@pytest.mark.parametrize("outcome", [1, OSError("exec format error")])
def test_approver_page_reports_a_failed_less(monkeypatch, outcome):
    def fake_run(argv, **kw):
        if isinstance(outcome, Exception):
            raise outcome
        return subprocess.CompletedProcess(argv, outcome)

    monkeypatch.setattr(hitl_approver.subprocess, "run", fake_run)
    assert hitl_approver.page("text", "/usr/bin/less") is False


@pytest.mark.asyncio
async def test_approver_failed_pager_prints_the_whole_request_before_the_prompt(key):
    redis = FakeRedis()
    aid = await _pending(redis, key)
    out, err = io.StringIO(), io.StringIO()
    prompted: list[str] = []
    rc = await hitl_approver.run(
        aid,
        deny=False,
        client=redis,
        private_key=key,
        confirm=lambda _p: prompted.append(out.getvalue()) or False,
        out=out,
        err=err,
        pager=lambda _text: False,
    )
    assert rc == hitl_approver.EXIT_REFUSED
    assert "the pager failed" in err.getvalue()
    # The operator never saw the pager, so the whole rendering is printed before the prompt.
    assert len(prompted) == 1 and "arguments:\n{" in prompted[0] and "\n---\n" in prompted[0]


def test_approver_main_passes_the_pager_to_run(monkeypatch):
    seen: dict = {}
    paged: list = []

    async def fake_run(approval_id, **kw):
        seen.update(kw)
        kw["pager"]("rendering")
        return hitl_approver.EXIT_REFUSED

    class _Client:
        async def aclose(self):
            return None

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(hitl_approver.os.path, "exists", lambda _p: True)
    monkeypatch.setattr(hitl_approver, "find_pager", lambda: "/usr/bin/less")
    monkeypatch.setattr(
        hitl_approver, "page", lambda text, less: paged.append((text, less)) or True
    )
    monkeypatch.setattr(
        hitl_approver, "load_config", lambda _p: {"private_key_path": "k", "state_url": "redis://x"}
    )
    monkeypatch.setattr(hitl_approver, "load_private_key", lambda _p: object())
    monkeypatch.setattr(hitl_approver, "run", fake_run)
    import redis.asyncio as aioredis

    monkeypatch.setattr(aioredis, "from_url", lambda *a, **k: _Client())
    assert hitl_approver.main(["--pager", f"{AGENT}.aaaaaaaaaaaa"]) == hitl_approver.EXIT_REFUSED
    assert seen["pager"] is not None and paged == [("rendering", "/usr/bin/less")]


def test_approver_main_pager_without_less_refuses(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(hitl_approver.os.path, "exists", lambda _p: True)
    monkeypatch.setattr(hitl_approver, "find_pager", lambda: None)
    assert hitl_approver.main(["--pager", f"{AGENT}.aaaaaaaaaaaa"]) == hitl_approver.EXIT_CONFIG
    assert "--pager needs less" in capsys.readouterr().err


def test_approver_help_lists_pager(capsys):
    with pytest.raises(SystemExit):
        hitl_approver.main(["--help"])
    assert "--pager" in capsys.readouterr().out


def test_approver_main_requires_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert hitl_approver.main([f"{AGENT}.aaaaaaaaaaaa"]) == hitl_approver.EXIT_REFUSED


def test_parse_approval_id():
    assert hitl_approver.parse_approval_id("sysadmin-01.26964c0a776b") == "sysadmin-01"
    assert hitl_approver.parse_approval_id("nodot") is None
    assert hitl_approver.parse_approval_id("a.") is None
    assert hitl_approver.parse_approval_id("a.b:c") is None


@pytest.mark.parametrize(
    "bad",
    [
        "developer.ABCDEF123456",  # uppercase hex: not what the generator emits
        "developer.abc",  # too short
        # Arabic-Indic digits: str.isalnum() accepts them
        "developer." + "".join(chr(0x0661 + i % 9) for i in range(12)),
        "*.aaaaaaaaaaaa",  # glob in the agent part
        "dev:x.aaaaaaaaaaaa",  # key separator in the agent part
        "developer.aaaaaaaaaaaa\n",  # trailing newline
        " developer.aaaaaaaaaaaa",
    ],
)
def test_parse_approval_id_refuses_non_generated_shapes(bad):
    assert hitl_approver.parse_approval_id(bad) is None


# ── key and config files ────────────────────────────────────────────────────


def _write_pem(path, key, private: bool) -> None:
    """Write a key file owner-only (0600) — public ones too; nothing here needs more. Tests of the
    permission check fake the stat result instead (see _pretend_mode), so the suite
    never creates a group- or world-readable key file."""
    if private:
        data = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    else:
        data = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    path.write_bytes(data)
    os.chmod(path, 0o600)


def _pretend_mode(monkeypatch, path, mode: int) -> None:
    """Make os.stat report ``mode`` permission bits for ``path`` only.

    Drives check_owner_only's refusal without creating a permissive file on disk.
    Everything else (file type, owner, other paths) is the real stat result.
    """
    real_stat = os.stat
    target = str(path)

    def fake_stat(p, *a, **kw):
        st = real_stat(p, *a, **kw)
        if str(p) != target:
            return st
        fields = list(st)
        fields[0] = (st.st_mode & ~0o7777) | mode
        return os.stat_result(fields)

    monkeypatch.setattr(os, "stat", fake_stat)


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o620, 0o602])
def test_private_key_permissions_are_checked(tmp_path, key, monkeypatch, mode):
    p = tmp_path / "k.pem"
    _write_pem(p, key, private=True)
    with monkeypatch.context() as m:
        _pretend_mode(m, p, mode)
        with pytest.raises(SigningKeyError, match=f"{mode:04o}"):
            load_private_key(p)
    os.chmod(p, 0o400)
    assert (
        load_private_key(p).public_key().public_bytes_raw() == key.public_key().public_bytes_raw()
    )


def test_non_ed25519_keys_are_refused(tmp_path):
    ecd = ec.generate_private_key(ec.SECP256R1())
    priv, pub = tmp_path / "ec.pem", tmp_path / "ec.pub"
    _write_pem(priv, ecd, private=True)
    _write_pem(pub, ecd, private=False)
    with pytest.raises(SigningKeyError, match="Ed25519"):
        load_private_key(priv)
    with pytest.raises(SigningKeyError, match="Ed25519"):
        load_public_key(pub)


def test_config_permissions_are_checked(tmp_path, monkeypatch):
    p = tmp_path / "approver.yml"
    p.write_text("state_url: redis://x\nprivate_key_path: /k\n")
    os.chmod(p, 0o600)
    with monkeypatch.context() as m:
        _pretend_mode(m, p, 0o640)
        with pytest.raises(SigningKeyError):
            hitl_approver.load_config(p)
    assert hitl_approver.load_config(p)["state_url"] == "redis://x"


def test_check_owner_only_refuses_directory(tmp_path):
    with pytest.raises(SigningKeyError):
        check_owner_only(tmp_path)


# ── manifest and retired routes ─────────────────────────────────────────────


def test_manifest_refuses_interactive_with_enforce():
    with pytest.raises(ValueError, match="interactive"):
        HitlConfig(
            mode="interactive",
            approval_required=["*"],
            signing={"mode": "enforce", "public_key_path": "/k.pub"},
        )


def test_manifest_allows_interactive_with_observe():
    cfg = HitlConfig(mode="interactive", signing={"mode": "observe", "public_key_path": "/k.pub"})
    assert cfg.signing.mode == "observe"


def test_manifest_requires_key_when_signing():
    with pytest.raises(ValueError, match="public_key_path"):
        HitlConfig(signing={"mode": "enforce"})


def test_manifest_default_is_off():
    assert HitlConfig().signing.mode == "off"


def test_build_middleware_fails_closed_on_missing_key(tmp_path):
    from scoped_mcp.exceptions import ConfigError
    from scoped_mcp.hitl import build_hitl_middleware

    cfg = HitlConfig(
        approval_required=["*"],
        signing={"mode": "enforce", "public_key_path": str(tmp_path / "absent.pub")},
    )
    with pytest.raises(ConfigError):
        build_hitl_middleware(cfg, PrefixedState(FakeRedis(), AGENT), AGENT, "build")


def _manifest(tmp_path, signing_mode: str, pub) -> str:
    p = tmp_path / "m.yaml"
    p.write_text(
        "agent_type: build\nmodules:\n  filesystem:\n    mode: read\n"
        "    config:\n      base_path: /tmp/x\n"
        "state_backend:\n  type: dragonfly\n  url: 'redis://localhost:6379/15'\n"
        "hitl:\n  approval_required: ['*']\n"
        f"  signing:\n    mode: {signing_mode}\n    public_key_path: {pub}\n"
        "    approve_command: sudo -u approver scoped-mcp-approve\n"
    )
    return str(p)


def test_cli_approve_refuses_under_enforce(tmp_path, key, capsys):
    pub = tmp_path / "k.pub"
    _write_pem(pub, key, private=False)
    ns = argparse.Namespace(
        manifest=_manifest(tmp_path, "enforce", pub),
        hitl_command="approve",
        approval_id="developer.abc",
    )
    assert run_hitl_command(ns) == 4
    assert "sudo -u approver scoped-mcp-approve developer.abc" in capsys.readouterr().err


def test_manifest_file_with_signing_loads(tmp_path, key):
    pub = tmp_path / "k.pub"
    _write_pem(pub, key, private=False)
    m = load_manifest(_manifest(tmp_path, "observe", pub))
    assert m.hitl.signing.mode == "observe"


def test_manifest_file_interactive_enforce_is_a_load_error(tmp_path, key):
    pub = tmp_path / "k.pub"
    _write_pem(pub, key, private=False)
    path = _manifest(tmp_path, "enforce", pub)
    with open(path, "a") as f:
        f.write("  mode: interactive\n")
    with pytest.raises(ManifestError):
        load_manifest(path)


def test_approve_route_absent_under_enforce(monkeypatch):
    from fastmcp import FastMCP
    from starlette.testclient import TestClient

    from scoped_mcp.hitl_http import register_hitl_routes
    from scoped_mcp.identity import AgentContext
    from scoped_mcp.state import InProcessBackend

    monkeypatch.setenv("SCOPED_MCP_HITL_TOKEN", "t")
    state = InProcessBackend()
    # A real pending record, so a live approve route would answer 200 and write a
    # token. A 404 is only meaningful if "not found" cannot be the route's answer.
    state._store[f"hitl:{AGENT}.abc"] = (
        json.dumps(
            {"tool": TOOL, "agent_id": AGENT, "args_hash": HASH, "approval_id": f"{AGENT}.abc"}
        ),
        time.monotonic() + 300,
    )
    server = FastMCP("scoped-mcp/test")
    register_hitl_routes(
        server,
        state,
        AgentContext(agent_id=AGENT, agent_type="build"),
        allow_unsigned_approve=False,
    )
    with TestClient(server.http_app()) as client:
        h = {"Authorization": "Bearer t"}
        r = client.post("/hitl/approve", json={"approval_id": f"{AGENT}.abc"}, headers=h)
        assert r.status_code in (404, 405)
        assert not [k for k in state._store if ":preapproved:" in k or "preapproved:" in k]
        pending = client.get("/hitl/pending", headers=h).json()["pending"]
        assert [p["approval_id"] for p in pending] == [f"{AGENT}.abc"]
        # deny still works: it only deletes
        d = client.post("/hitl/deny", json={"approval_id": f"{AGENT}.abc"}, headers=h)
        assert d.status_code == 200 and d.json()["status"] == "denied"


def test_every_reason_class_has_a_test():
    """Guard: a new reason class must come with a test that produces it."""
    from pathlib import Path

    src = Path(__file__).read_text()
    for r in ALL_REASONS:
        const = "REASON_" + r.upper()
        assert src.count(const) >= 2, f"{const} is not exercised"


@pytest.mark.asyncio
async def test_approver_approve_marks_decided_so_the_broker_never_says_expired(key, monkeypatch):
    """vikunja#628 E: after a signed approval, the broker's approve of the same id answers
    already_decided, even once the request's timeout has passed."""
    from scoped_mcp import hitl_endpoint

    redis = FakeRedis()
    aid = await _pending(redis, key)
    rc = await hitl_approver.run(
        aid, deny=False, client=redis, private_key=key, confirm=lambda _p: True
    )
    assert rc == hitl_approver.EXIT_OK
    assert json.loads(redis.store[f"scoped-mcp:{AGENT}:hitl:issued:{aid}"]) == {"decided": True}
    later = time.time() + 10_000
    monkeypatch.setattr(hitl_endpoint.time, "time", lambda: later)
    result = await hitl_endpoint.approve(PrefixedState(redis, AGENT), AGENT, aid)
    assert result["status"] == "already_decided"


@pytest.mark.asyncio
async def test_approver_refusal_leaves_the_marker_undecided(key):
    redis = FakeRedis()
    aid = await _pending(redis, key)
    rc = await hitl_approver.run(
        aid, deny=False, client=redis, private_key=key, confirm=lambda _p: False
    )
    assert rc == hitl_approver.EXIT_REFUSED
    assert set(json.loads(redis.store[f"scoped-mcp:{AGENT}:hitl:issued:{aid}"])) == {"expires_at"}


# ── the real _tty_confirm: only an explicit yes signs ────────────────────────
# Every run() test injected confirm=lambda. `not in ("n", "no")` survived, so Enter at
# "Approve? [y/N]" would have signed.


@pytest.mark.parametrize("answer", ["y\n", "yes\n", " Y \n", "YES\n"])
def test_tty_confirm_approves_only_an_explicit_yes(monkeypatch, capsys, answer: str) -> None:
    import io

    from scoped_mcp import hitl_approver

    monkeypatch.setattr(hitl_approver, "open", lambda *a, **k: io.StringIO(answer), raising=False)
    assert hitl_approver._tty_confirm("Approve? [y/N] ") is True
    assert "Approve? [y/N] " in capsys.readouterr().out


@pytest.mark.parametrize("answer", ["\n", "n\n", "no\n", "yess\n", "ye\n", "", "maybe\n"])
def test_tty_confirm_refuses_anything_else(monkeypatch, answer: str) -> None:
    import io

    from scoped_mcp import hitl_approver

    monkeypatch.setattr(hitl_approver, "open", lambda *a, **k: io.StringIO(answer), raising=False)
    assert hitl_approver._tty_confirm("Approve? [y/N] ") is False


def test_tty_confirm_refuses_when_the_tty_cannot_open(monkeypatch) -> None:
    from scoped_mcp import hitl_approver

    def _no_tty(*a, **k):
        raise OSError("no controlling terminal")

    monkeypatch.setattr(hitl_approver, "open", _no_tty, raising=False)
    assert hitl_approver._tty_confirm("Approve? [y/N] ") is False


def test_tty_confirm_flushes_typed_ahead_input_before_the_prompt(monkeypatch, capsys) -> None:
    import io

    from scoped_mcp import hitl_approver

    events: list = []

    class _Tty(io.StringIO):
        def fileno(self) -> int:
            return 7

        def readline(self, *a):
            events.append("read")
            return "y\n"

    def _flush(fd, queue):
        events.append(("flush", fd, queue, capsys.readouterr().out))

    monkeypatch.setattr(hitl_approver, "open", lambda *a, **k: _Tty(), raising=False)
    monkeypatch.setattr(hitl_approver.termios, "tcflush", _flush)
    assert hitl_approver._tty_confirm("Approve? [y/N] ") is True
    # Flushed on the terminal's input queue, before the prompt was written, then read.
    assert events == [("flush", 7, hitl_approver.termios.TCIFLUSH, ""), "read"]


def test_tty_confirm_reads_the_controlling_terminal(monkeypatch) -> None:
    import io

    from scoped_mcp import hitl_approver

    opened: list = []

    def _open(path, *a, **k):
        opened.append(path)
        return io.StringIO("y\n")

    monkeypatch.setattr(hitl_approver, "open", _open, raising=False)
    hitl_approver._tty_confirm("? ")
    assert opened == ["/dev/tty"]


# ── the approver shows the structure under a secret-looking key ──────────────
# 1.25.0 adds `auth` and `credentials` to the secret-looking names, and those often hold
# a dict. Hiding the whole dict would hide what is signed (`role: admin`) behind one
# digest. A container under such a key is shown member by member; only a scalar under a
# secret-looking name is hidden, and a list inherits its parent's name.


def _render_args(arguments: dict) -> str:
    rec = {"agent_id": AGENT, "tool": TOOL, "approval_id": "a.b", "arguments": arguments}
    return hitl_approver.render_request(rec)


@pytest.mark.parametrize("key", ["auth", "credentials", "token", "Proxy-Authorization"])
def test_render_shows_a_dict_under_a_secret_looking_key_member_by_member(key: str) -> None:
    out = _render_args({key: {"role": "admin", "password": "hunter2-hidden", "verify": False}})
    assert '"role": "admin"' in out
    assert '"verify": false' in out
    assert "hunter2-hidden" not in out
    assert "<hidden: " in out


@pytest.mark.parametrize("key", ["auth", "credentials", "apiKey"])
def test_render_hides_each_scalar_in_a_list_under_a_secret_looking_key(key: str) -> None:
    out = _render_args({key: ["first-secret-value", "second-secret-value"]})
    assert "first-secret-value" not in out and "second-secret-value" not in out
    assert out.count("<hidden: ") == 2


# A member of a container under a secret-looking key is hidden too, unless its own key
# names something that is never a secret. Judging members only by their own keys put
# `password: {"value": ...}` on the operator's screen in clear.
@pytest.mark.parametrize(
    ("arguments", "secret"),
    [
        ({"password": {"value": "pw-in-clear-1"}}, "pw-in-clear-1"),
        ({"credentials": {"value": "cred-in-clear-2"}}, "cred-in-clear-2"),
        ({"auth": {"basic": "dXNlcjpwYXNzMw=="}}, "dXNlcjpwYXNzMw=="),
        ({"token": [{"v": "tok-in-clear-4"}]}, "tok-in-clear-4"),
        ({"auth": {"username": "bob", "pass": "pass-in-clear-5"}}, "pass-in-clear-5"),
        ({"auth": {"nested": {"deeper": "deep-in-clear-6"}}}, "deep-in-clear-6"),
        ({"secret": {"pin": 482913}}, "482913"),
        # A plain member key does not make a credential-shaped value safe to show.
        ({"auth": {"scheme": "Basic dXNlcjpwYXNzNw=="}}, "dXNlcjpwYXNzNw=="),
        ({"auth": {"type": "Bearer tok-in-clear-8"}}, "tok-in-clear-8"),
        ({"auth": {"user": "name:pw-in-clear-9"}}, "pw-in-clear-9"),
        ({"auth": {"user": ["ok", "name:pw-in-clear-10"]}}, "pw-in-clear-10"),
        ({"auth": {"role": "x" * 65}}, "x" * 65),
        ({"auth": {"mode": 4829131}}, "4829131"),
        # The plain-value check is a fullmatch: a `$`-anchored match would accept a
        # trailing newline. The rendered JSON escapes it, hence the literal backslash.
        ({"auth": {"role": "admin\n"}}, "admin\\n"),
        # A list under a plural name is hidden, so its numbers are too, although a number
        # directly under the plural name is a count and is shown (CodeRabbit, PR 170).
        ({"secrets": [482913]}, "482913"),
        ({"passwords": [[5829134]]}, "5829134"),
    ],
)
def test_render_hides_a_member_under_a_secret_looking_ancestor(
    arguments: dict, secret: str
) -> None:
    out = _render_args(arguments)
    assert secret not in out
    assert "<hidden: " in out


@pytest.mark.parametrize("member", ["role", "type", "scheme", "mode", "username", "user", "Role"])
def test_render_shows_a_non_secret_member_under_a_secret_looking_key(member: str) -> None:
    out = _render_args({"auth": {member: "shown-value", "other": "hidden-value"}})
    assert '"shown-value"' in out
    assert "hidden-value" not in out


@pytest.mark.parametrize("value", ["admin", "basic", "bob", "bob@example.org", "read-only_v1.2"])
def test_render_shows_a_short_token_free_plain_member_value(value: str) -> None:
    out = _render_args({"auth": {"user": value}})
    assert json.dumps(value) in out


def test_render_shows_a_non_secret_member_outside_any_secret_key() -> None:
    out = _render_args({"options": {"value": "plain", "nested": {"x": "also-plain"}}})
    assert '"plain"' in out and '"also-plain"' in out


def test_render_still_hides_a_scalar_under_a_new_secret_looking_key() -> None:
    out = _render_args({"auth": "Basic dXNlcjpwYXNz", "credentials": "plain-credential"})
    assert "dXNlcjpwYXNz" not in out and "plain-credential" not in out


# ── the approver hides credentials only (2280a4f2319db890) ────────────────────
# The audit predicate hides any *_KEY name and Vault identifiers such as `session` and
# `accessor`; over-hiding is cheap in a log. On the signing display it hid what the
# operator signs: whose public key, which object, which session. The approver has its
# own rule: credential names are hidden, key-material names are hidden unless the value
# is a public key, and everything else is shown. The audit log keeps its wider rule.


def _armour(kind: str) -> str:
    """A PEM private-key armour line, built in pieces so no scanner reads a key here."""
    return "-----" + kind + " PRIVATE" + " KEY-----"


_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ted@x"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("public_key", _PUBKEY),
        ("publicKey", _PUBKEY),
        ("public_key", "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----"),
        ("ssh_key", _PUBKEY),
        ("deploy_key", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ deploy@ci"),
        ("object_key", "backups/2026/12/forge.tar.zst"),
        ("cache_key", "user:42:profile"),
        ("session", "prod-db"),
        ("accessor", "hmac-accessor-7f3a9c"),
        ("lease_id", "database/creds/ro/abc123"),
        ("role_id", "role-id-0b1c2d"),
    ],
)
def test_approver_shows_identifiers_the_audit_log_hides(key: str, value: str) -> None:
    from scoped_mcp.audit import _sanitize_value

    out = _render_args({key: value})
    assert json.dumps(value) in out, out
    assert "<hidden: " not in out
    # The audit log is unchanged: it still hides these names.
    assert _sanitize_value({key: value}, "") == {key: "<redacted>"}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("password", "hunter2-in-clear"),
        ("api_key", "ak-in-clear-1"),
        ("apiKey", "ak-in-clear-2"),
        ("authtoken", "ngrok-in-clear-3"),
        ("clientsecret", "cs-in-clear-4"),
        ("private_key", "pk-in-clear-5"),
        ("privateKey", "pk-in-clear-6"),
        ("secret_key", "sk-in-clear-7"),
        ("aws_secret_access_key", "sak-in-clear-8"),
        ("secret_id", "sid-in-clear-9"),
        ("Proxy-Authorization", "Basic dXNlcjpwdy1pbi1jbGVhcg=="),
        ("cookie", "sid-cookie-in-clear-10"),
        ("bearer", "bearer-in-clear-11"),
        ("auth", "auth-in-clear-12"),
        # Key-material names show a public key only.
        ("ssh_key", "AAAA-not-a-public-key-13"),
        ("signing_key", "c2lnbmluZy1rZXktMTQ="),
        ("deploy_key", _armour("BEGIN OPENSSH") + "\nb3BlbnNzaC1rZXktdjE15\n"),
        # A bare access_key is a credential, as in the audit log (CR-02).
        ("access_key", "ak-in-clear-19"),
        ("ACCESS_KEY", "ak-in-clear-20"),
        # Odd casing that the camelCase split breaks up (SSH_KE_Y) (CR-03).
        ("ssh_KeY", "km-in-clear-21"),
        ("tls_KeY", "km-in-clear-22"),
        # One row per list entry that only that entry decides (F-05).
        ("ngrokapikey", "ak-in-clear-23"),
        ("db_pwd", "pw-in-clear-24"),
        ("db_pass", "pw-in-clear-25"),
        ("gpg_passphrase", "pp-in-clear-26"),
        ("session_cookies", "ck-in-clear-27"),
        ("proxy_auth_header", "ah-in-clear-28"),
    ],
)
def test_approver_hides_credentials(key: str, value: str) -> None:
    out = _render_args({key: value})
    assert json.dumps(value) not in out, out
    for line in value.splitlines():
        if "in-clear" in line or len(line) > 12:
            assert json.dumps(line)[1:-1] not in out, line
    assert "<hidden: " in out


# Each key-material entry, separated and glued, decides its own row (F-04, F-05).
@pytest.mark.parametrize(
    "key",
    [
        "user_ssh_key",
        "user_deploy_key",
        "user_host_key",
        "user_signing_key",
        "user_encryption_key",
        "user_master_key",
        "user_hmac_key",
        "user_session_key",
        "user_client_key",
        "user_tls_key",
        "user_ssl_key",
        "user_jwt_key",
        "user_gpg_key",
        "user_pgp_key",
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
def test_approver_hides_key_material_unless_public(key: str) -> None:
    out = _render_args({key: "raw-key-material-in-clear"})
    assert "raw-key-material-in-clear" not in out and "<hidden: " in out
    assert json.dumps(_PUBKEY) in _render_args({key: _PUBKEY})


# ── the approver hides by name only, never by content (F-01, R2-01) ──────────────
# Content rules let the requesting agent choose what the operator doesn't see. Round 1 hid a
# whole value that carried private-key marker text; round 2 hid a validated key body, and a
# one-word line shaped like base64 between forged markers still ran under `bash -c` unseen.
# The agent writes the bytes either way, so a value is hidden only for the name it sits
# under: a private key under a plain name is shown, on the operator's own terminal.


def _private_pem(fmt: str) -> str:
    if fmt == "ec-encrypted":
        return (
            ec.generate_private_key(ec.SECP256R1())
            .private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.BestAvailableEncryption(b"pw"),
            )
            .decode()
        )
    if fmt == "pgp":
        import base64 as b64
        import textwrap

        body = b64.b64encode(os.urandom(300)).decode()
        return (
            _armour("BEGIN PGP").replace("KEY-----", "KEY BLOCK-----")
            + "\nVersion: test\n\n"
            + "\n".join(textwrap.wrap(body, 64))
            + "\n=AbCd\n"
            + _armour("END PGP").replace("KEY-----", "KEY BLOCK-----")
            + "\n"
        )
    private_format = {
        "pkcs8": serialization.PrivateFormat.PKCS8,
        "openssh": serialization.PrivateFormat.OpenSSH,
    }[fmt]
    return (
        Ed25519PrivateKey.generate()
        .private_bytes(serialization.Encoding.PEM, private_format, serialization.NoEncryption())
        .decode()
    )


_R2_01_FILLER = "A" * 64


@pytest.mark.parametrize("fmt", ["pkcs8", "openssh", "ec-encrypted", "pgp"])
@pytest.mark.parametrize("key", ["content", "note", "body", "public_key"])
def test_approver_shows_a_private_key_under_a_plain_name(fmt: str, key: str) -> None:
    value = "before the block\n" + _private_pem(fmt) + "after the block"
    out = _render_args({key: value})
    assert json.dumps(value) in out, out
    assert "<hidden: " not in out


@pytest.mark.parametrize("key", ["private_key", "ssh_key", "deploy_key", "tls_key"])
def test_approver_hides_a_private_key_under_a_credential_or_key_material_name(key: str) -> None:
    pem = _private_pem("openssh")
    out = _render_args({key: pem})
    for line in pem.splitlines():
        if not line.startswith("-----"):
            assert line not in out, line
    assert "<hidden: " in out


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /tmp/x # " + _armour("BEGIN"),
        "rm -rf /tmp/x\n" + _armour("END"),
        _armour("BEGIN") + "\nrm -rf /tmp/x\n" + _armour("END"),
        _armour("BEGIN") + "\nrm -rf /tmp/x",
        _armour("BEGIN") + "\nreboot\n" + "A" * 64 + "\n" + _armour("END"),
        _armour("BEGIN") + "\nNote: rm -rf /tmp/x\n" + _armour("END"),
        # R2-01: a one-word program line after a body-shaped filler line, between markers.
        "true " + _armour("BEGIN") + "\n" + _R2_01_FILLER + "\nhostname\n" + _armour("END"),
        # R2-01: a single absolute path padded with slashes to a body line's width.
        _armour("BEGIN") + "\n" + "/" * 47 + "/usr/bin/hostname\n" + _armour("END"),
        # A real key body followed by a command: both shown.
        _private_pem("pkcs8") + "rm -rf /tmp/x\n",
        # Escaped newlines (an env line) and a truncated paste.
        "KEY=" + _private_pem("openssh").replace("\n", "\\n"),
        _private_pem("openssh").split("-----END")[0],
    ],
)
def test_approver_shows_a_command_that_carries_private_key_markers(command: str) -> None:
    out = _render_args({"command": command})
    assert json.dumps(command) in out, out
    assert "<hidden: " not in out


@pytest.mark.parametrize("closed", [False, True])
def test_approver_renders_many_private_key_markers_quickly(closed: bool) -> None:
    # 40 000 markers: the display must stay fast on a value the agent writes.
    marker = _armour("BEGIN") + "\n" + (_armour("END") + "\n" if closed else "")
    value = marker * 40_000
    start = time.monotonic()
    out = _render_args({"content": value})
    assert time.monotonic() - start < 5.0
    assert "<hidden: " not in out


def test_approver_key_material_dict_hides_members() -> None:
    out = _render_args({"ssh_key": {"type": "ed25519", "material": "km-in-clear-18"}})
    assert '"type": "ed25519"' in out
    assert "km-in-clear-18" not in out

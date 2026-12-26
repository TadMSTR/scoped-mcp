"""Tests for hitl_cli.py — operator HITL approval CLI."""

from __future__ import annotations

import argparse
import json

import pytest

from scoped_mcp.hitl_cli import (
    _decide,
    _key_for,
    _list_pending,
    _parse_approval_id,
    _preapproval_key_for,
    run_hitl_command,
)
from scoped_mcp.manifest import load_manifest

# ── Pure unit tests (no Redis) ─────────────────────────────────────────────────


class TestParseApprovalId:
    def test_valid_returns_tuple(self):
        assert _parse_approval_id("agent-1.abcdef123456") == ("agent-1", "abcdef123456")

    def test_no_dot_returns_none(self):
        assert _parse_approval_id("nodot") is None

    def test_empty_agent_id_returns_none(self):
        assert _parse_approval_id(".abcdef123456") is None

    def test_empty_suffix_returns_none(self):
        assert _parse_approval_id("agent-1.") is None

    def test_rsplit_on_last_dot(self):
        # agent_id may contain dots — rsplit limit=1 splits on the last one
        result = _parse_approval_id("agent.with.dots.suffix")
        assert result == ("agent.with.dots", "suffix")


class TestKeyFor:
    def test_well_formed(self):
        assert _key_for("agent-1.abcdef123456") == "scoped-mcp:agent-1:hitl:agent-1.abcdef123456"

    def test_malformed_raises(self):
        with pytest.raises(ValueError, match="malformed"):
            _key_for("no-dot")


class TestPreapprovalKeyFor:
    def test_structure(self):
        key = _preapproval_key_for("agent-1", "githost-mcp_git_push", "abc123def45678")
        assert key == "scoped-mcp:agent-1:hitl:preapproved:githost-mcp_git_push:abc123def45678"


_VALID_MODULES = (
    "agent_type: research\nmodules:\n  filesystem:\n    mode: read\n"
    "    config:\n      base_path: /tmp/x\n"
)


class TestRunHitlCommandNoRedis:
    def _make_args(self, tmp_path, manifest_yaml, hitl_command="list", **extra):
        p = tmp_path / "manifest.yaml"
        p.write_text(manifest_yaml)
        return argparse.Namespace(manifest=str(p), hitl_command=hitl_command, **extra)

    def test_missing_manifest_returns_1(self, tmp_path):
        ns = argparse.Namespace(
            manifest=str(tmp_path / "nonexistent.yaml"),
            hitl_command="list",
        )
        assert run_hitl_command(ns) == 1

    def test_in_process_backend_returns_1(self, tmp_path):
        # A manifest that LOADS, so the 1 is the in-process refusal and not a
        # validation failure. The old fixture used fields the schema forbids, so it
        # returned 1 for the wrong reason.
        yaml = _VALID_MODULES
        ns = self._make_args(tmp_path, yaml)
        assert load_manifest(ns.manifest).state_backend.type == "in_process"
        assert run_hitl_command(ns) == 1

    def test_unknown_subcommand_returns_1(self, tmp_path):
        yaml = (
            _VALID_MODULES
            + "state_backend:\n  type: dragonfly\n  url: 'redis://localhost:6379/15'\n"
        )
        ns = self._make_args(tmp_path, yaml, hitl_command="bogus-command")
        load_manifest(ns.manifest)  # loads — the 1 must come from the subcommand
        assert run_hitl_command(ns) == 1


# ── Async integration tests (require Redis on localhost:6379) ──────────────────

_REDIS_URL = "redis://localhost:6379/15"


@pytest.mark.asyncio
async def test_list_pending_empty(redis_client, capsys):
    rc = await _list_pending(_REDIS_URL, _client=redis_client)
    assert rc == 0
    assert "(no pending approvals)" in capsys.readouterr().out


@pytest.mark.asyncio
async def test_list_pending_with_entry(redis_client, capsys):
    approval_id = "test-agent-1.aabbcc112233"
    key = f"scoped-mcp:test-agent-1:hitl:{approval_id}"
    payload = json.dumps(
        {"approval_id": approval_id, "agent_id": "test-agent-1", "tool": "git_push"}
    )
    await redis_client.set(key, payload, ex=60)
    try:
        rc = await _list_pending(_REDIS_URL, _client=redis_client)
        assert rc == 0
        out = capsys.readouterr().out
        assert approval_id in out
        assert "git_push" in out
    finally:
        await redis_client.delete(key)


@pytest.mark.asyncio
async def test_list_pending_skips_preapproval_keys(redis_client, capsys):
    pre_key = "scoped-mcp:test-agent-1:hitl:preapproved:git_push"
    await redis_client.set(pre_key, "approved", ex=60)
    try:
        rc = await _list_pending(_REDIS_URL, _client=redis_client)
        assert rc == 0
        out = capsys.readouterr().out
        # Pre-approval key must not surface as a pending approval
        assert "preapproved" not in out
    finally:
        await redis_client.delete(pre_key)


@pytest.mark.asyncio
async def test_decide_approve_writes_preapproval_and_deletes_pending(redis_client):
    approval_id = "test-agent-1.ddeeff445566"
    pending_key = f"scoped-mcp:test-agent-1:hitl:{approval_id}"
    args_hash = "deadbeef01234567"
    pre_key = f"scoped-mcp:test-agent-1:hitl:preapproved:git_push:{args_hash}"
    payload = json.dumps(
        {
            "approval_id": approval_id,
            "agent_id": "test-agent-1",
            "tool": "git_push",
            "args_hash": args_hash,
        }
    )
    await redis_client.set(pending_key, payload, ex=60)
    try:
        rc = await _decide(_REDIS_URL, approval_id, "approve", _client=redis_client)
        assert rc == 0
        assert await redis_client.get(pending_key) is None
        token = json.loads(await redis_client.get(pre_key))
        assert token == {"status": "approved", "approval_id": approval_id}
    finally:
        await redis_client.delete(pending_key)
        await redis_client.delete(pre_key)


@pytest.mark.asyncio
async def test_decide_reject_deletes_pending_no_preapproval(redis_client):
    approval_id = "test-agent-1.778899aabbcc"
    pending_key = f"scoped-mcp:test-agent-1:hitl:{approval_id}"
    pre_key = "scoped-mcp:test-agent-1:hitl:preapproved:git_push"
    payload = json.dumps(
        {"approval_id": approval_id, "agent_id": "test-agent-1", "tool": "git_push"}
    )
    await redis_client.set(pending_key, payload, ex=60)
    try:
        rc = await _decide(_REDIS_URL, approval_id, "reject", _client=redis_client)
        assert rc == 0
        assert await redis_client.get(pending_key) is None
        assert await redis_client.get(pre_key) is None
    finally:
        await redis_client.delete(pending_key)
        await redis_client.delete(pre_key)


@pytest.mark.asyncio
async def test_decide_missing_approval_id_returns_3(redis_client):
    rc = await _decide(_REDIS_URL, "test-agent-1.nonexistentabc", "approve", _client=redis_client)
    assert rc == 3


# ── side keys and the decided marker (vikunja#628 E) ──────────────────────────


@pytest.mark.asyncio
async def test_list_pending_survives_a_deny_tombstone(redis_client, capsys):
    """Before 1.22.0 the tombstone's value "1" was appended as an int and `.get` crashed."""
    approval_id = "test-agent-1.ddeeff445566"
    pending_key = f"scoped-mcp:test-agent-1:hitl:{approval_id}"
    tomb = "scoped-mcp:test-agent-1:hitl:denied:test-agent-1.aabbcc000000"
    marker = "scoped-mcp:test-agent-1:hitl:issued:test-agent-1.aabbcc000000"
    payload = json.dumps({"approval_id": approval_id, "agent_id": "test-agent-1", "tool": "x"})
    await redis_client.set(pending_key, payload, ex=60)
    await redis_client.set(tomb, "1", ex=60)
    await redis_client.set(marker, json.dumps({"decided": True}), ex=60)
    try:
        rc = await _list_pending(_REDIS_URL, _client=redis_client)
        out = capsys.readouterr().out
        assert rc == 0
        assert out.strip().splitlines() == [f"{approval_id}  agent=test-agent-1  tool=x"]
    finally:
        await redis_client.delete(pending_key, tomb, marker)


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["approve", "reject"])
async def test_decide_marks_the_request_decided(redis_client, decision):
    approval_id = "test-agent-1.112233445566"
    key = f"scoped-mcp:test-agent-1:hitl:{approval_id}"
    marker = f"scoped-mcp:test-agent-1:hitl:issued:{approval_id}"
    payload = json.dumps(
        {"approval_id": approval_id, "agent_id": "test-agent-1", "tool": "t", "args_hash": "h"}
    )
    await redis_client.set(key, payload, ex=60)
    try:
        assert await _decide(_REDIS_URL, approval_id, decision, _client=redis_client) == 0
        assert json.loads(await redis_client.get(marker)) == {"decided": True}
    finally:
        await redis_client.delete(
            key,
            marker,
            f"scoped-mcp:test-agent-1:hitl:denied:{approval_id}",
            "scoped-mcp:test-agent-1:hitl:preapproved:t:h",
        )


# ── `hitl reject` through run_hitl_command (no Redis needed) ─────────────────
# Reject tests called _decide directly with the literal "reject". Mapping a reasonless
# reject to approve in run_hitl_command survived, which would write a pre-approval token.


class _MemRedis:
    """The subset of redis.asyncio _decide uses, over a dict."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    async def get(self, k: str) -> str | None:
        return self.store.get(k)

    async def set(self, k: str, v: str, ex: int | None = None) -> None:
        self.store[k] = v

    async def delete(self, k: str) -> None:
        self.store.pop(k, None)

    async def aclose(self) -> None:
        pass


@pytest.mark.parametrize("reason", [None, "", "wrong target"])
def test_run_hitl_command_reject_writes_no_preapproval(tmp_path, monkeypatch, capsys, reason):
    import redis.asyncio as aioredis

    from scoped_mcp.hitl_events import deny_tombstone_key

    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        "agent_type: build\nmodules:\n  filesystem:\n    mode: read\n"
        "    config:\n      base_path: /tmp/x\n"
        "state_backend:\n  type: dragonfly\n  url: 'redis://127.0.0.1:1/15'\n"
        "hitl:\n  approval_required: ['*']\n"
    )
    approval_id = "developer.abcdef123456"
    fake = _MemRedis()
    pending_key = _key_for(approval_id)
    fake.store[pending_key] = json.dumps(
        {"tool": "gitea_pr_merge", "args_hash": "deadbeefcafe0001", "approval_id": approval_id}
    )
    monkeypatch.setattr(aioredis, "from_url", lambda *a, **k: fake)

    ns = argparse.Namespace(
        manifest=str(manifest), hitl_command="reject", approval_id=approval_id, reason=reason
    )
    assert run_hitl_command(ns) == 0
    assert capsys.readouterr().out.strip() == f"rejected: {approval_id}"
    assert [k for k in fake.store if ":preapproved:" in k] == []
    assert pending_key not in fake.store
    assert f"scoped-mcp:developer:{deny_tombstone_key(approval_id)}" in fake.store


# ── `hitl approve` through run_hitl_command, signing off ────────────────────
# Only reject, the enforce refusal and list went through run_hitl_command. Mapping
# approve to reject in the dispatch survived: the operator's approval would deny the call.


def test_run_hitl_command_approve_writes_a_preapproval(tmp_path, monkeypatch, capsys):
    import redis.asyncio as aioredis

    from scoped_mcp.hitl_events import deny_tombstone_key

    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        "agent_type: build\nmodules:\n  filesystem:\n    mode: read\n"
        "    config:\n      base_path: /tmp/x\n"
        "state_backend:\n  type: dragonfly\n  url: 'redis://127.0.0.1:1/15'\n"
        "hitl:\n  approval_required: ['*']\n"
    )
    approval_id = "developer.abcdef123456"
    fake = _MemRedis()
    pending_key = _key_for(approval_id)
    fake.store[pending_key] = json.dumps(
        {"tool": "gitea_pr_merge", "args_hash": "deadbeefcafe0001", "approval_id": approval_id}
    )
    monkeypatch.setattr(aioredis, "from_url", lambda *a, **k: fake)

    ns = argparse.Namespace(manifest=str(manifest), hitl_command="approve", approval_id=approval_id)
    assert run_hitl_command(ns) == 0
    assert capsys.readouterr().out.strip() == f"approved: {approval_id}"
    assert [k for k in fake.store if ":preapproved:" in k], "no pre-approval token was written"
    assert pending_key not in fake.store
    assert f"scoped-mcp:developer:{deny_tombstone_key(approval_id)}" not in fake.store

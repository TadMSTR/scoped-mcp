"""Tests for scoping.py — PrefixScope, NamespaceScope.

Scoping tests are the most critical tests in this repo. They verify that
the security boundary holds under normal use AND adversarial inputs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from scoped_mcp.exceptions import ScopeViolation
from scoped_mcp.identity import AgentContext
from scoped_mcp.scoping import NamespaceScope, PrefixScope

# ── PrefixScope ───────────────────────────────────────────────────────────────


@pytest.fixture
def tmp_base(tmp_path: Path) -> Path:
    """A temporary base directory for PrefixScope tests."""
    (tmp_path / "agents" / "test-agent-1").mkdir(parents=True)
    (tmp_path / "agents" / "test-agent-2").mkdir(parents=True)
    return tmp_path


def test_prefix_scope_apply(tmp_base: Path, agent_ctx: AgentContext) -> None:
    scope = PrefixScope(str(tmp_base))
    scoped = scope.apply("notes/file.txt", agent_ctx)
    assert scoped == str(tmp_base / "agents" / "test-agent-1" / "notes" / "file.txt")


def test_prefix_scope_enforce_valid(tmp_base: Path, agent_ctx: AgentContext) -> None:
    scope = PrefixScope(str(tmp_base))
    valid_path = str(tmp_base / "agents" / "test-agent-1" / "file.txt")
    # Should not raise
    scope.enforce(valid_path, agent_ctx)


def test_prefix_scope_enforce_cross_agent(
    tmp_base: Path, agent_ctx: AgentContext, other_agent_ctx: AgentContext
) -> None:
    scope = PrefixScope(str(tmp_base))
    other_path = str(tmp_base / "agents" / "test-agent-2" / "secret.txt")
    with pytest.raises(ScopeViolation):
        scope.enforce(other_path, agent_ctx)


def test_prefix_scope_dotdot_traversal(tmp_base: Path, agent_ctx: AgentContext) -> None:
    scope = PrefixScope(str(tmp_base))
    traversal = str(tmp_base / "agents" / "test-agent-1" / ".." / ".." / "etc" / "passwd")
    with pytest.raises(ScopeViolation):
        scope.enforce(traversal, agent_ctx)


def test_prefix_scope_absolute_escape(tmp_base: Path, agent_ctx: AgentContext) -> None:
    scope = PrefixScope(str(tmp_base))
    with pytest.raises(ScopeViolation):
        scope.enforce("/etc/passwd", agent_ctx)


def test_prefix_scope_symlink_escape(tmp_base: Path, agent_ctx: AgentContext) -> None:
    """A symlink inside the agent root pointing outside must be blocked."""
    agent_root = tmp_base / "agents" / "test-agent-1"
    outside_dir = tmp_base / "outside"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_text("sensitive")

    link = agent_root / "escape_link"
    link.symlink_to(outside_dir)

    scope = PrefixScope(str(tmp_base))
    with pytest.raises(ScopeViolation):
        scope.enforce(str(link / "secret.txt"), agent_ctx)


def test_prefix_scope_write_target_nonexistent(tmp_base: Path, agent_ctx: AgentContext) -> None:
    """Enforce should work for paths that don't exist yet (e.g. write targets)."""
    scope = PrefixScope(str(tmp_base))
    new_file = str(tmp_base / "agents" / "test-agent-1" / "new_dir" / "new_file.txt")
    # Should not raise — path is within scope even if it doesn't exist yet
    scope.enforce(new_file, agent_ctx)


def test_prefix_scope_symlink_ancestor_with_nonexistent_tail(
    tmp_base: Path, agent_ctx: AgentContext
) -> None:
    """M8: operator-seeded symlink to an existing directory, with a non-existent tail.

    ``link`` exists, so the first check resolves it and rejects the path before the
    ancestor walk runs. The dangling-link case below is the one only the walk catches.
    """
    agent_root = tmp_base / "agents" / "test-agent-1"
    outside_dir = tmp_base / "outside"
    outside_dir.mkdir()

    link = agent_root / "escape_link"
    link.symlink_to(outside_dir)

    scope = PrefixScope(str(tmp_base))
    new_path = str(link / "new_file.txt")
    # Match the message, not "symlink": pytest names tmp_path after the test, so that
    # word is in the path and would match any error (vikunja#1219).
    with pytest.raises(ScopeViolation, match="is outside the agent scope"):
        scope.enforce(new_path, agent_ctx)


def test_prefix_scope_dangling_symlink_ancestor_is_caught(
    tmp_base: Path, agent_ctx: AgentContext
) -> None:
    """M8. Writing to ``pending/payload.txt`` would create
    ``outside/not-yet/payload.txt``.

    Only the ancestor walk caught this while the first check reattached a missing
    tail to its deepest existing ancestor. ``realpath`` follows a dangling link, so
    the first check now rejects it; the walk is covered directly below.
    """
    agent_root = tmp_base / "agents" / "test-agent-1"
    outside = tmp_base / "outside"
    outside.mkdir()
    link = agent_root / "pending"
    link.symlink_to(outside / "not-yet")
    assert not link.exists()  # dangling

    scope = PrefixScope(str(tmp_base))
    with pytest.raises(ScopeViolation, match="is outside the agent scope"):
        scope.enforce(str(link / "payload.txt"), agent_ctx)


def test_ancestor_walk_catches_dangling_symlink(tmp_base: Path, agent_ctx: AgentContext) -> None:
    """The defence-in-depth walk still rejects a dangling link on its own."""
    agent_root = tmp_base / "agents" / "test-agent-1"
    link = agent_root / "pending"
    link.symlink_to(tmp_base / "outside" / "not-yet")
    with pytest.raises(ScopeViolation, match="crosses a symlink at"):
        PrefixScope._check_ancestor_symlinks(
            link / "payload.txt", agent_root, "pending/payload.txt", agent_ctx
        )


def test_ancestor_walk_rejects_target_outside_root(tmp_base: Path, agent_ctx: AgentContext) -> None:
    """A target outside the root raises; it used to return silently (80f5d7bd8533d688)."""
    agent_root = tmp_base / "agents" / "test-agent-1"
    with pytest.raises(ScopeViolation, match="is outside the agent scope"):
        PrefixScope._check_ancestor_symlinks(
            tmp_base / "agents" / "test-agent-2" / "f", agent_root, "../test-agent-2/f", agent_ctx
        )


@pytest.mark.parametrize(
    "rel",
    ["nx/../../test-agent-2/evil.txt", "q2/q3/../../../../../escaped.txt"],
)
def test_prefix_scope_missing_dir_dotdot_escape(
    tmp_base: Path, agent_ctx: AgentContext, rel: str
) -> None:
    """``..`` after a missing component is collapsed before the check (80f5d7bd8533d688)."""
    scope = PrefixScope(str(tmp_base))
    with pytest.raises(ScopeViolation, match="is outside the agent scope"):
        scope.enforce(scope.apply(rel, agent_ctx), agent_ctx)


def test_resolve_checked_returns_normalised_path(tmp_base: Path, agent_ctx: AgentContext) -> None:
    scope = PrefixScope(str(tmp_base))
    got = scope.resolve_checked(scope.apply("missing/../sub/f.txt", agent_ctx), agent_ctx)
    assert got == tmp_base.resolve() / "agents" / "test-agent-1" / "sub" / "f.txt"


@pytest.mark.parametrize(
    ("rel", "expected"),
    [
        ("in/../../x.txt", "x.txt"),
        ("in/../x.txt", "a/x.txt"),
        ("in/../../../test-agent-1/a/y.txt", "a/y.txt"),
    ],
)
def test_resolve_checked_dotdot_after_in_scope_symlink(
    tmp_base: Path, agent_ctx: AgentContext, rel: str, expected: str
) -> None:
    """``..`` after a symlink is resolved against the link's target, as the kernel does.
    The lexical projection of these paths leaves the root; the resolved path does not, so
    they are in scope (a 1.22.1 behaviour the realpath change briefly refused)."""
    agent_root = tmp_base / "agents" / "test-agent-1"
    (agent_root / "a" / "b").mkdir(parents=True)
    (agent_root / "in").symlink_to(agent_root / "a" / "b")
    scope = PrefixScope(str(tmp_base))
    got = scope.resolve_checked(scope.apply(rel, agent_ctx), agent_ctx)
    assert got == agent_root.resolve() / expected


@pytest.mark.parametrize(
    "rel",
    ["in/../../../x.txt", "in/../../../test-agent-2/x.txt", "in/../../../../escaped.txt"],
)
def test_resolve_checked_dotdot_after_symlink_still_refuses_escape(
    tmp_base: Path, agent_ctx: AgentContext, rel: str
) -> None:
    """Control: the same shape is refused once the resolved path leaves the root."""
    agent_root = tmp_base / "agents" / "test-agent-1"
    (agent_root / "a" / "b").mkdir(parents=True)
    (agent_root / "in").symlink_to(agent_root / "a" / "b")
    scope = PrefixScope(str(tmp_base))
    with pytest.raises(ScopeViolation):
        scope.resolve_checked(scope.apply(rel, agent_ctx), agent_ctx)


# ── NamespaceScope ────────────────────────────────────────────────────────────


def test_namespace_scope_apply(agent_ctx: AgentContext) -> None:
    scope = NamespaceScope()
    assert scope.apply("mykey", agent_ctx) == "test-agent-1:mykey"


def test_namespace_scope_enforce_valid(agent_ctx: AgentContext) -> None:
    scope = NamespaceScope()
    scope.enforce("test-agent-1:mykey", agent_ctx)


def test_namespace_scope_enforce_wrong_prefix(agent_ctx: AgentContext) -> None:
    scope = NamespaceScope()
    with pytest.raises(ScopeViolation):
        scope.enforce("test-agent-2:mykey", agent_ctx)


def test_namespace_scope_enforce_no_prefix(agent_ctx: AgentContext) -> None:
    scope = NamespaceScope()
    with pytest.raises(ScopeViolation):
        scope.enforce("mykey", agent_ctx)


def test_existing_link_then_dotdot_follows_the_link(
    tmp_base: Path, agent_ctx: AgentContext
) -> None:
    """The sibling of the missing-component case (FW-34): ``..`` after an existing symlink
    climbs from the link's target, as the kernel does, not lexically back to the root."""
    agent_root = tmp_base / "agents" / "test-agent-1"
    outside = tmp_base / "outside" / "inner"
    outside.mkdir(parents=True)
    (agent_root / "out").symlink_to(outside)
    scope = PrefixScope(str(tmp_base))
    with pytest.raises(ScopeViolation, match="is outside the agent scope"):
        scope.enforce(scope.apply("out/../x.txt", agent_ctx), agent_ctx)

    deep = agent_root / "a" / "b"
    deep.mkdir(parents=True)
    (agent_root / "in").symlink_to(deep)
    got = scope.resolve_checked(scope.apply("in/../x.txt", agent_ctx), agent_ctx)
    assert got == (agent_root / "a" / "x.txt").resolve()

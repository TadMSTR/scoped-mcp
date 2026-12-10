"""Tests for modules/filesystem.py — PrefixScope enforcement, read/write/delete."""

from __future__ import annotations

from pathlib import Path

import pytest

from scoped_mcp.exceptions import ScopeViolation
from scoped_mcp.identity import AgentContext
from scoped_mcp.modules.filesystem import FilesystemModule


@pytest.fixture
def base_path(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture
def fs_module(base_path: Path, agent_ctx: AgentContext) -> FilesystemModule:
    return FilesystemModule(
        agent_ctx=agent_ctx,
        credentials={},
        config={"base_path": str(base_path)},
    )


@pytest.fixture
def other_fs_module(base_path: Path, other_agent_ctx: AgentContext) -> FilesystemModule:
    return FilesystemModule(
        agent_ctx=other_agent_ctx,
        credentials={},
        config={"base_path": str(base_path)},
    )


# ── Happy-path read/write/delete ──────────────────────────────────────────────


@pytest.mark.asyncio
async def test_write_and_read_file(fs_module: FilesystemModule) -> None:
    result = await fs_module.write_file("hello.txt", "hello world")
    assert result is True
    content = await fs_module.read_file("hello.txt")
    assert content == "hello world"


@pytest.mark.asyncio
async def test_list_dir_after_write(fs_module: FilesystemModule) -> None:
    await fs_module.write_file("a.txt", "a")
    await fs_module.write_file("b.txt", "b")
    entries = await fs_module.list_dir()
    assert "a.txt" in entries
    assert "b.txt" in entries


@pytest.mark.asyncio
async def test_write_creates_parent_dirs(fs_module: FilesystemModule) -> None:
    await fs_module.write_file("subdir/nested/file.txt", "nested content")
    content = await fs_module.read_file("subdir/nested/file.txt")
    assert content == "nested content"


@pytest.mark.asyncio
async def test_delete_file(fs_module: FilesystemModule) -> None:
    await fs_module.write_file("to_delete.txt", "bye")
    result = await fs_module.delete_file("to_delete.txt")
    assert result is True
    with pytest.raises(FileNotFoundError):
        await fs_module.read_file("to_delete.txt")


@pytest.mark.asyncio
async def test_read_nonexistent_raises(fs_module: FilesystemModule) -> None:
    with pytest.raises(FileNotFoundError):
        await fs_module.read_file("nonexistent.txt")


@pytest.mark.asyncio
async def test_delete_nonexistent_raises(fs_module: FilesystemModule) -> None:
    with pytest.raises(FileNotFoundError):
        await fs_module.delete_file("ghost.txt")


# ── Cross-agent isolation ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_cross_agent_read_blocked(
    fs_module: FilesystemModule,
    other_fs_module: FilesystemModule,
    base_path: Path,
    other_agent_ctx: AgentContext,
) -> None:
    """Agent 1 cannot read a file written by agent 2."""
    await other_fs_module.write_file("secret.txt", "agent2 data")
    other_root = base_path / "agents" / "test-agent-2" / "secret.txt"
    with pytest.raises(ScopeViolation):
        await fs_module.read_file(str(other_root))


@pytest.mark.asyncio
async def test_cross_agent_write_blocked(
    fs_module: FilesystemModule,
    base_path: Path,
) -> None:
    other_target = str(base_path / "agents" / "test-agent-2" / "evil.txt")
    with pytest.raises(ScopeViolation):
        await fs_module.write_file(other_target, "injection")


# ── Traversal attack prevention ───────────────────────────────────────────────


@pytest.mark.asyncio
async def test_dotdot_traversal_blocked(
    fs_module: FilesystemModule,
    base_path: Path,
    agent_ctx: AgentContext,
) -> None:
    traversal = str(base_path / "agents" / "test-agent-1" / ".." / ".." / "etc" / "passwd")
    with pytest.raises(ScopeViolation):
        await fs_module.read_file(traversal)


@pytest.mark.asyncio
async def test_absolute_escape_blocked(fs_module: FilesystemModule) -> None:
    with pytest.raises(ScopeViolation):
        await fs_module.read_file("/etc/passwd")


@pytest.mark.asyncio
async def test_symlink_escape_blocked(
    fs_module: FilesystemModule,
    base_path: Path,
    agent_ctx: AgentContext,
) -> None:
    agent_root = base_path / "agents" / "test-agent-1"
    outside = base_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside data")
    link = agent_root / "escape"
    link.symlink_to(outside)
    with pytest.raises(ScopeViolation):
        await fs_module.read_file(str(link / "secret.txt"))


# ── Config validation ─────────────────────────────────────────────────────────


def test_missing_base_path_raises(agent_ctx: AgentContext) -> None:
    with pytest.raises(ValueError, match="base_path"):
        FilesystemModule(agent_ctx=agent_ctx, credentials={}, config={})


# ── <missing-dir>/.. escapes (code review 80f5d7bd8533d688) ──────────────────
# enforce() used to rebuild a non-existent target from its parts without collapsing
# "..", so "nx/../../<other>" passed the check; write_file's mkdir then created "nx"
# and the kernel resolved the escape. Each case asserts the violation AND that
# nothing was created, since the mkdir was what made the escape real.


@pytest.fixture
def nested_base(tmp_path: Path) -> Path:
    """A base_path one level below tmp_path, so a climb above it is observable."""
    base = tmp_path / "base"
    base.mkdir()
    (base / "agents" / "test-agent-2").mkdir(parents=True)
    return base


@pytest.fixture
def nested_fs(nested_base: Path, agent_ctx: AgentContext) -> FilesystemModule:
    return FilesystemModule(
        agent_ctx=agent_ctx, credentials={}, config={"base_path": str(nested_base)}
    )


def _all_entries(root: Path) -> set[Path]:
    return set(root.rglob("*"))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        "nx/../../test-agent-2/evil.txt",  # into a sibling agent's root
        "q2/q3/../../../../../escaped.txt",  # above base_path
        "a/b/c/../../../../../../escaped.txt",  # further above base_path
    ],
)
async def test_write_missing_dir_dotdot_escape_blocked(
    nested_fs: FilesystemModule, tmp_path: Path, path: str
) -> None:
    before = _all_entries(tmp_path)
    with pytest.raises(ScopeViolation):
        await nested_fs.write_file(path, "injection")
    assert _all_entries(tmp_path) == before


@pytest.mark.asyncio
async def test_write_symlink_in_missing_tail_blocked(
    nested_fs: FilesystemModule, nested_base: Path, tmp_path: Path
) -> None:
    """M8 kept: a link to an existing outside dir, followed by a missing directory."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (nested_base / "agents" / "test-agent-1" / "link").symlink_to(outside)
    before = _all_entries(tmp_path)
    with pytest.raises(ScopeViolation):
        await nested_fs.write_file("link/newdir/payload.txt", "x")
    assert _all_entries(tmp_path) == before


@pytest.mark.asyncio
async def test_write_dangling_symlink_blocked(
    nested_fs: FilesystemModule, nested_base: Path, tmp_path: Path
) -> None:
    (nested_base / "agents" / "test-agent-1" / "pending").symlink_to(tmp_path / "not-yet")
    before = _all_entries(tmp_path)
    with pytest.raises(ScopeViolation):
        await nested_fs.write_file("pending/payload.txt", "x")
    assert _all_entries(tmp_path) == before


@pytest.mark.asyncio
async def test_write_uses_the_checked_path(nested_fs: FilesystemModule, nested_base: Path) -> None:
    """An in-scope "missing/.." path writes to the normalised target and creates no
    "missing" directory: the verb acts on the path that was checked, not the raw input."""
    agent_root = nested_base / "agents" / "test-agent-1"
    assert await nested_fs.write_file("missing/../ok.txt", "fine") is True
    assert (agent_root / "ok.txt").read_text() == "fine"
    assert not (agent_root / "missing").exists()


# ── delete_file acts on the named entry, not a symlink's target ───────────────
#
# A symlink inside the root is an entry like any other: deleting it removes the link and
# leaves its target alone. The scope check still resolves the link, so a link that points
# outside the root is refused, and nothing is deleted.


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name",
    ["link", "./link", "sub/../link", "link/", "nested/link"],
)
async def test_delete_symlink_removes_link_not_target(
    fs_module: FilesystemModule, base_path: Path, name: str
) -> None:
    agent_root = base_path / "agents" / "test-agent-1"
    (agent_root / "sub").mkdir()
    (agent_root / "nested").mkdir()
    target = agent_root / "target.txt"
    target.write_text("keep")
    link_dir = agent_root / "nested" if name.startswith("nested/") else agent_root
    link = link_dir / "link"
    link.symlink_to(target)

    assert await fs_module.delete_file(name) is True

    assert not link.is_symlink() and not link.exists()
    assert target.read_text() == "keep"


@pytest.mark.asyncio
async def test_delete_symlink_to_directory_is_refused(
    fs_module: FilesystemModule, base_path: Path
) -> None:
    agent_root = base_path / "agents" / "test-agent-1"
    (agent_root / "d").mkdir()
    (agent_root / "d" / "f.txt").write_text("keep")
    (agent_root / "dlink").symlink_to(agent_root / "d")
    with pytest.raises(IsADirectoryError):
        await fs_module.delete_file("dlink")
    assert (agent_root / "dlink").is_symlink()
    assert (agent_root / "d" / "f.txt").read_text() == "keep"


@pytest.mark.asyncio
async def test_delete_symlink_pointing_outside_is_refused(
    fs_module: FilesystemModule, base_path: Path
) -> None:
    agent_root = base_path / "agents" / "test-agent-1"
    outside = base_path / "outside.txt"
    outside.write_text("keep")
    (agent_root / "out").symlink_to(outside)
    with pytest.raises(ScopeViolation):
        await fs_module.delete_file("out")
    assert (agent_root / "out").is_symlink()
    assert outside.read_text() == "keep"


@pytest.mark.asyncio
async def test_delete_link_in_other_agent_dir_pointing_into_root_is_refused(
    fs_module: FilesystemModule, other_fs_module: FilesystemModule, base_path: Path
) -> None:
    # The path's realpath lands in this agent's root, so resolve_checked accepts it.
    # Only _entry's parent check stops delete_file unlinking the other agent's entry.
    agent_root = base_path / "agents" / "test-agent-1"
    other_root = base_path / "agents" / "test-agent-2"
    other_root.mkdir(parents=True, exist_ok=True)
    target = agent_root / "target.txt"
    target.write_text("keep")
    (other_root / "lnk").symlink_to(target)

    with pytest.raises(ScopeViolation):
        await fs_module.delete_file("../test-agent-2/lnk")
    assert (other_root / "lnk").is_symlink()
    assert target.read_text() == "keep"


@pytest.mark.asyncio
@pytest.mark.parametrize("name", [".", "..", "sub/..", ""])
async def test_delete_directory_names_are_refused(
    fs_module: FilesystemModule, base_path: Path, name: str
) -> None:
    agent_root = base_path / "agents" / "test-agent-1"
    (agent_root / "sub").mkdir()
    with pytest.raises((IsADirectoryError, ScopeViolation)):
        await fs_module.delete_file(name)
    assert (agent_root / "sub").is_dir()

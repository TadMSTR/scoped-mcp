"""filesystem size cap and regular-file checks.

The unit is bytes on disk: a write counts the UTF-8 encoded content, a read the
file's size. A FIFO, socket or device node under the agent root is refused
without being opened for a blocking read or write.
"""

from __future__ import annotations

import os
import socket
import stat
import threading
import time
from pathlib import Path

import pytest

from scoped_mcp.identity import AgentContext
from scoped_mcp.modules import filesystem as fs_mod
from scoped_mcp.modules.filesystem import DEFAULT_MAX_FILE_BYTES, FilesystemModule

CAP = 16
_REAL_OPEN = os.open  # tests below patch os.open; the helper thread must not see that


@pytest.fixture
def fs(tmp_path: Path, agent_ctx: AgentContext) -> FilesystemModule:
    return FilesystemModule(
        agent_ctx=agent_ctx,
        credentials={},
        config={"base_path": str(tmp_path), "max_file_bytes": CAP},
    )


def _root(fs: FilesystemModule) -> Path:
    return Path(fs._scope.apply("", fs.agent_ctx))


def _unblock_later(fifo: Path, *, for_reader: bool) -> threading.Thread:
    """Open the other end of ``fifo`` after 2 s, so a blocking open returns.

    A blocking open is a synchronous call that no asyncio timeout can interrupt; this
    turns "the module blocked" into a slow refusal the test can measure, not a hang.
    """

    def run() -> None:
        time.sleep(2)
        flags = (os.O_WRONLY if for_reader else os.O_RDONLY) | os.O_NONBLOCK
        try:
            os.close(_REAL_OPEN(fifo, flags))
        except OSError:
            pass  # the module already refused and closed its end: nothing to unblock

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


async def _refused_promptly(coro) -> None:
    start = time.monotonic()
    with pytest.raises(ValueError, match="Not a regular file"):
        await coro
    assert time.monotonic() - start < 1, "the module blocked on the FIFO before refusing it"


def test_default_cap_is_ten_mib(tmp_path: Path, agent_ctx: AgentContext) -> None:
    mod = FilesystemModule(agent_ctx=agent_ctx, credentials={}, config={"base_path": str(tmp_path)})
    assert mod._max_bytes == DEFAULT_MAX_FILE_BYTES == 10 * 1024 * 1024


@pytest.mark.parametrize("bad", [0, -1, "10", 1.5, True])
def test_bad_cap_is_refused(tmp_path: Path, agent_ctx: AgentContext, bad: object) -> None:
    with pytest.raises(ValueError, match="max_file_bytes"):
        FilesystemModule(
            agent_ctx=agent_ctx,
            credentials={},
            config={"base_path": str(tmp_path), "max_file_bytes": bad},
        )


# ── write_file ────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_write_at_cap_is_accepted(fs: FilesystemModule) -> None:
    assert await fs.write_file("a.txt", "x" * CAP) is True
    assert (_root(fs) / "a.txt").read_bytes() == b"x" * CAP


@pytest.mark.asyncio
async def test_write_one_byte_over_cap_is_refused(fs: FilesystemModule) -> None:
    with pytest.raises(ValueError, match="max_file_bytes"):
        await fs.write_file("a.txt", "x" * (CAP + 1))
    assert not (_root(fs) / "a.txt").exists()


@pytest.mark.asyncio
async def test_write_cap_counts_encoded_bytes_not_characters(fs: FilesystemModule) -> None:
    # 6 characters, 18 bytes in UTF-8: under the cap in characters, over it in bytes.
    content = "€" * 6
    assert len(content) <= CAP < len(content.encode("utf-8"))
    with pytest.raises(ValueError, match="18 bytes"):
        await fs.write_file("a.txt", content)


@pytest.mark.asyncio
async def test_new_file_is_owner_only_whatever_the_umask(fs: FilesystemModule) -> None:
    old = os.umask(0)
    try:
        await fs.write_file("a.txt", "x")
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.lstat(_root(fs) / "a.txt").st_mode) == 0o600


@pytest.mark.asyncio
async def test_write_replaces_a_longer_file(fs: FilesystemModule) -> None:
    await fs.write_file("a.txt", "x" * CAP)
    await fs.write_file("a.txt", "y")
    assert (_root(fs) / "a.txt").read_bytes() == b"y"


@pytest.mark.asyncio
async def test_write_to_a_fifo_is_refused_without_blocking(fs: FilesystemModule) -> None:
    os.mkfifo(_root(fs) / "pipe")
    _unblock_later(_root(fs) / "pipe", for_reader=False)
    await _refused_promptly(fs.write_file("pipe", "x"))


# ── read_file ─────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_read_at_cap_is_returned(fs: FilesystemModule) -> None:
    (_root(fs) / "a.txt").write_bytes(b"x" * CAP)
    assert await fs.read_file("a.txt") == "x" * CAP


@pytest.mark.asyncio
async def test_read_over_cap_is_refused_before_reading(
    fs: FilesystemModule, monkeypatch: pytest.MonkeyPatch
) -> None:
    (_root(fs) / "big.txt").write_bytes(b"x" * (CAP + 1))
    reads: list[int] = []
    real_fdopen = os.fdopen

    class _Recording:
        def __init__(self, fh) -> None:
            self._fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *exc) -> None:
            self._fh.close()

        def fileno(self) -> int:
            return self._fh.fileno()

        def read(self, n: int = -1) -> bytes:
            reads.append(n)
            return self._fh.read(n)

    monkeypatch.setattr(fs_mod.os, "fdopen", lambda fd, mode: _Recording(real_fdopen(fd, mode)))
    with pytest.raises(ValueError, match=f"{CAP + 1} bytes"):
        await fs.read_file("big.txt")
    assert reads == [], "the file was read before its size was checked"


@pytest.mark.asyncio
async def test_read_refuses_a_file_that_grew_past_the_cap_after_fstat(
    fs: FilesystemModule, monkeypatch: pytest.MonkeyPatch
) -> None:
    """fstat said it fit; the read itself returns more than the cap."""
    target = _root(fs) / "grows.txt"
    target.write_bytes(b"x")
    real_fstat = os.fstat

    def _fstat_then_grow(fd: int):
        st = real_fstat(fd)
        target.write_bytes(b"x" * (CAP + 5))
        return st

    monkeypatch.setattr(fs_mod.os, "fstat", _fstat_then_grow)
    with pytest.raises(ValueError, match=f"{CAP + 1} bytes"):
        await fs.read_file("grows.txt")


@pytest.mark.asyncio
async def test_read_a_fifo_is_refused_without_blocking(fs: FilesystemModule) -> None:
    os.mkfifo(_root(fs) / "pipe")
    _unblock_later(_root(fs) / "pipe", for_reader=True)
    await _refused_promptly(fs.read_file("pipe"))


def _swap_to_fifo_at_open(monkeypatch: pytest.MonkeyPatch, target: Path, *, reader: bool) -> None:
    """Replace ``target`` with a FIFO just before the module's own os.open call."""

    def _swap_then_open(path, flags, *a):
        if Path(path) == target.resolve() and not stat_is_fifo(target):
            target.unlink()
            os.mkfifo(target)
            _unblock_later(target, for_reader=reader)
        return _REAL_OPEN(path, flags, *a)

    monkeypatch.setattr(fs_mod.os, "open", _swap_then_open)


def stat_is_fifo(path: Path) -> bool:
    import stat

    return path.exists() and stat.S_ISFIFO(os.lstat(path).st_mode)


@pytest.mark.asyncio
async def test_read_a_fifo_swapped_in_after_lstat_is_refused(
    fs: FilesystemModule, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lstat saw a regular file; by the open it is a FIFO. O_NONBLOCK + fstat refuse it."""
    target = _root(fs) / "swap"
    target.write_bytes(b"x")
    _swap_to_fifo_at_open(monkeypatch, target, reader=True)
    await _refused_promptly(fs.read_file("swap"))


@pytest.mark.asyncio
async def test_write_to_a_fifo_swapped_in_after_lstat_is_refused(
    fs: FilesystemModule, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _root(fs) / "swap"
    target.write_bytes(b"x")
    _swap_to_fifo_at_open(monkeypatch, target, reader=False)
    await _refused_promptly(fs.write_file("swap", "y"))


@pytest.mark.asyncio
async def test_read_a_socket_is_refused(fs: FilesystemModule, tmp_path: Path) -> None:
    path = _root(fs) / "s.sock"
    if len(str(path)) > 100:
        pytest.skip("unix socket path too long for this tmp dir")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(path))
        with pytest.raises(ValueError, match="Not a regular file"):
            await fs.read_file("s.sock")
    finally:
        sock.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("verb", ["read", "write"])
async def test_symlink_swapped_in_at_open_is_refused_without_the_server_path(
    fs: FilesystemModule, monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    """O_NOFOLLOW fails with ELOOP, whose text names the absolute server path."""
    target = _root(fs) / "swap"
    target.write_bytes(b"x")
    (_root(fs) / "other").write_bytes(b"y")

    def _swap_then_open(path, flags, *a):
        if Path(path) == target.resolve() and not target.is_symlink():
            target.unlink()
            target.symlink_to(_root(fs) / "other")
        return _REAL_OPEN(path, flags, *a)

    monkeypatch.setattr(fs_mod.os, "open", _swap_then_open)
    call = fs.read_file("swap") if verb == "read" else fs.write_file("swap", "z")
    with pytest.raises(ValueError, match="Not a regular file: swap") as info:
        await call
    assert str(_root(fs)) not in str(info.value)
    assert (_root(fs) / "other").read_bytes() == b"y"

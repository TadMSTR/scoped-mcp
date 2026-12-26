"""Filesystem module — file read/write scoped to the agent's directory prefix.

Scope: PrefixScope with base_path from config. All paths are resolved to
agents/{agent_id}/ under the base_path. Traversal attacks and symlink
escapes are blocked by PrefixScope.enforce() before any I/O.

Config:
    base_path (str): required — root directory under which agent subdirs live.
    max_file_bytes (int): optional — largest file, in bytes on disk, that
        read_file returns or write_file writes. Default 10 MiB. Written content
        is counted UTF-8 encoded. There is no file-count or total-size quota.

read_file and write_file act on regular files only: a FIFO, socket or device
node under the agent root is refused without being read or written.

Required credentials: none.
"""

from __future__ import annotations

import contextlib
import errno
import os
import stat
from pathlib import Path
from typing import ClassVar

from ..scoping import PrefixScope
from ._base import ToolModule, tool

DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024


def _max_file_bytes(config: dict) -> int:
    value = config.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("filesystem 'max_file_bytes' must be a positive integer")
    return value


class FilesystemModule(ToolModule):
    name: ClassVar[str] = "filesystem"
    scoping: ClassVar[PrefixScope | None] = None  # instantiated in __init__
    required_credentials: ClassVar[list[str]] = []

    def __init__(self, agent_ctx, credentials, config):
        super().__init__(agent_ctx, credentials, config)
        base_path = config.get("base_path")
        if not base_path:
            raise ValueError("filesystem module requires 'base_path' in config")
        self._scope = PrefixScope(str(base_path))
        self._max_bytes = _max_file_bytes(config)
        # Ensure agent directory exists
        agent_root = Path(self._scope.apply("", agent_ctx))
        agent_root.mkdir(parents=True, exist_ok=True)

    def _resolve(self, path: str) -> str:
        """Resolve a path under the agent root, enforce scope, and return the checked path.

        Every verb must act on the returned path. It is fully resolved, so the raw
        input's ``..`` segments never reach mkdir, write_text or unlink.
        """
        absolute = path if os.path.isabs(path) else self._scope.apply(path, self.agent_ctx)
        return str(self._scope.resolve_checked(absolute, self.agent_ctx))

    def _entry(self, path: str, resolved: str) -> Path:
        """The directory entry ``path`` names, for verbs that act on the entry itself.

        ``resolved`` follows a symlink in the last component, so unlinking it would
        delete the link's target and leave the link. This keeps the last component as
        written and resolves only its parent, through the same scope check. ``.``,
        ``..`` and an empty name have no entry of their own: ``resolved`` is returned.
        """
        absolute = path if os.path.isabs(path) else self._scope.apply(path, self.agent_ctx)
        absolute = absolute.rstrip("/") or absolute
        parent, name = os.path.split(absolute)
        if name in ("", ".", ".."):
            return Path(resolved)
        return self._scope.resolve_checked(parent, self.agent_ctx) / name

    @staticmethod
    def _open(absolute: str, flags: int, path: str) -> int:
        """os.open, with the two ways a non-regular entry fails reported as such.

        ELOOP: O_NOFOLLOW met a symlink. ENXIO: O_NONBLOCK write-open of a FIFO with no
        reader. Both name the server-side path in their text, so neither is re-raised.
        """
        try:
            # 0o600: a file the module creates is readable by its owner only. Applies to
            # new files; an existing file keeps its mode.
            return os.open(absolute, flags, 0o600)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENXIO):
                raise ValueError(f"Not a regular file: {path}") from None
            raise

    @staticmethod
    def _require_regular(mode: int, path: str) -> None:
        if not stat.S_ISREG(mode):
            raise ValueError(f"Not a regular file: {path}")

    def _require_within_cap(self, size: int, path: str) -> None:
        if size > self._max_bytes:
            raise ValueError(
                f"File {path} is {size} bytes, over this module's max_file_bytes "
                f"({self._max_bytes})"
            )

    @tool(mode="read")
    async def read_file(self, path: str) -> str:
        """Read the contents of a file within the agent's scoped directory.

        Args:
            path: relative path from the agent root, or absolute path within scope.

        Returns:
            File contents as a string.
        """
        absolute = self._resolve(path)
        try:
            mode = os.lstat(absolute).st_mode
        except FileNotFoundError:
            raise FileNotFoundError(f"File not found: {path}") from None
        if stat.S_ISDIR(mode):
            raise IsADirectoryError(f"Path is a directory, not a file: {path}")
        self._require_regular(mode, path)
        # O_NONBLOCK: a FIFO swapped in after the lstat opens at once instead of
        # blocking, and the fstat below refuses it. O_NOFOLLOW: so does a symlink.
        fd = self._open(absolute, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, path)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            self._require_regular(st.st_mode, path)
            self._require_within_cap(st.st_size, path)
            # Read one byte past the cap: a file that grew since the fstat is refused too.
            data = fh.read(self._max_bytes + 1)
        self._require_within_cap(len(data), path)
        return data.decode("utf-8")

    @tool(mode="read")
    async def list_dir(self, path: str = "") -> list[str]:
        """List the contents of a directory within the agent's scoped directory.

        Args:
            path: relative path from the agent root, or empty string for the root.

        Returns:
            List of entry names (files and directories) in the directory.
        """
        absolute = self._resolve(path) if path else self._scope.apply("", self.agent_ctx)
        target = Path(absolute)
        if not target.exists():
            raise FileNotFoundError(f"Directory not found: {path!r}")
        if not target.is_dir():
            raise NotADirectoryError(f"Path is not a directory: {path!r}")
        return sorted(entry.name for entry in target.iterdir())

    @tool(mode="write")
    async def write_file(self, path: str, content: str) -> bool:
        """Write content to a file within the agent's scoped directory.

        Creates parent directories if they don't exist.

        Args:
            path: relative path from the agent root, or absolute path within scope.
            content: string content to write.

        Returns:
            True on success.
        """
        data = content.encode("utf-8")
        self._require_within_cap(len(data), path)
        absolute = self._resolve(path)
        target = Path(absolute)
        with contextlib.suppress(FileNotFoundError):
            self._require_regular(os.lstat(absolute).st_mode, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = self._open(absolute, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, path)
        with os.fdopen(fd, "wb") as fh:
            self._require_regular(os.fstat(fh.fileno()).st_mode, path)
            fh.truncate(0)
            fh.write(data)
        return True

    @tool(mode="write")
    async def delete_file(self, path: str) -> bool:
        """Delete a file within the agent's scoped directory.

        Args:
            path: relative path from the agent root, or absolute path within scope.

        Returns:
            True on success.
        """
        absolute = self._resolve(path)
        target = Path(absolute)
        if not target.exists():
            raise FileNotFoundError(f"File not found: {path}")
        if target.is_dir():
            raise IsADirectoryError(f"Path is a directory; cannot delete with delete_file: {path}")
        # The scope check above resolved a symlink to its target; delete the link itself.
        self._entry(path, absolute).unlink()
        return True

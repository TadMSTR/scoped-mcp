"""SQLite module — per-agent database file isolation.

Each agent gets its own SQLite file at ``{db_dir}/agent_{agent_id}.db``. Agents
cannot read or write each other's files regardless of SQL shape — isolation is
a filesystem property, not a SQL property. SQL parsing via sqlglot still enforces
SELECT-only for reads and blocks PRAGMA/ATTACH/DETACH/DROP/multi-statement batches
as defense in depth.

Config:
    db_dir (str): required — directory holding per-agent DB files. Created with
        mode 0o700 if it does not exist.
    max_rows (int): optional — most rows ``query`` returns. Default 1000.
    max_result_bytes (int): optional — most bytes of row data ``query`` returns,
        counting UTF-8 text and blob bytes and 8 per number. Also the longest
        single value a query may build. Default 10 MiB.
    max_query_seconds (float): optional — wall-clock limit on every statement,
        reads and writes. A statement still running is aborted. Default 10.

``query`` returns ``{"rows": [...], "truncated": bool}``. ``truncated`` is true
when rows were left out because of ``max_rows`` or ``max_result_bytes``.

Required credentials: none (SQLite uses a local file).
"""

from __future__ import annotations

import asyncio
import math
import sqlite3
import time
from pathlib import Path
from typing import Any, ClassVar

import aiosqlite
import sqlglot
import sqlglot.expressions as exp

from ..exceptions import ScopeViolation
from ._base import ToolModule, tool

_BLOCKED_STATEMENT_TYPES = (
    exp.Command,
    exp.Pragma,
    exp.Attach,
    exp.Detach,
    exp.Drop,
)

_ALLOWED_COL_TYPES = {
    "INTEGER",
    "TEXT",
    "REAL",
    "BLOB",
    "NUMERIC",
    "BOOLEAN",
    "INTEGER PRIMARY KEY",
    "INTEGER PRIMARY KEY AUTOINCREMENT",
    "TEXT PRIMARY KEY",
    "INTEGER NOT NULL",
    "TEXT NOT NULL",
    "REAL NOT NULL",
    "INTEGER UNIQUE",
    "TEXT UNIQUE",
    "INTEGER DEFAULT 0",
    "TEXT DEFAULT ''",
}


DEFAULT_MAX_ROWS = 1000
DEFAULT_MAX_RESULT_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_QUERY_SECONDS = 10.0
# SQLite's default hard limit on one string or blob (SQLITE_MAX_LENGTH). A larger
# setlimit is silently clamped to it, and one past a C int overflows.
_SQLITE_MAX_LENGTH = 1_000_000_000
# Added to the per-value limit for the record SQLite's sorter builds from a whole row
# (ORDER BY, DISTINCT, GROUP BY): its header is up to 9 bytes per column, and 2000
# columns (SQLITE_LIMIT_COLUMN's default) fit well inside this.
_RECORD_HEADROOM = 64 * 1024
# VM instructions between deadline checks: frequent enough that an abort lands
# within milliseconds of the deadline, rare enough to cost nothing measurable.
_PROGRESS_INTERVAL = 1000


def _positive_int(config: dict, key: str, default: int) -> int:
    value = config.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"sqlite '{key}' must be a positive integer")
    return value


def _positive_seconds(config: dict, key: str, default: float) -> float:
    value = config.get(key, default)
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"sqlite '{key}' must be a positive number of seconds")
    return float(value)


def _value_bytes(value: Any) -> int:
    if isinstance(value, str):
        return len(value.encode("utf-8"))
    if isinstance(value, bytes):
        return len(value)
    return 8


def _length_limited_connection(max_length: int) -> type[sqlite3.Connection]:
    """A sqlite3.Connection class that caps any single string or blob at ``max_length``.

    Passed to ``sqlite3.connect`` as ``factory``, so the limit is set inside
    aiosqlite's own thread before any statement runs. SQLite then refuses to build
    an oversized value (``randomblob(1e9)``) instead of allocating it.
    """

    class _LengthLimited(sqlite3.Connection):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, max_length)

    return _LengthLimited


class SqliteModule(ToolModule):
    name: ClassVar[str] = "sqlite"
    required_credentials: ClassVar[list[str]] = []

    def __init__(self, agent_ctx, credentials, config):
        super().__init__(agent_ctx, credentials, config)
        db_dir = config.get("db_dir")
        if not db_dir and config.get("db_path"):
            raise ValueError(
                "sqlite module: 'db_path' is no longer supported. Use 'db_dir' — a "
                "directory; each agent gets its own {db_dir}/agent_{agent_id}.db file. "
                "See CHANGELOG for migration notes."
            )
        if not db_dir:
            raise ValueError("sqlite module requires 'db_dir' in config")

        dir_path = Path(db_dir)
        dir_path.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._db_dir = dir_path
        self._db_file = dir_path / f"agent_{agent_ctx.agent_id}.db"
        self._max_rows = _positive_int(config, "max_rows", DEFAULT_MAX_ROWS)
        self._max_result_bytes = _positive_int(config, "max_result_bytes", DEFAULT_MAX_RESULT_BYTES)
        if self._max_result_bytes > _SQLITE_MAX_LENGTH:
            raise ValueError(
                f"sqlite 'max_result_bytes' must be at most {_SQLITE_MAX_LENGTH} "
                "(SQLite's largest string or blob)"
            )
        self._max_seconds = _positive_seconds(
            config, "max_query_seconds", DEFAULT_MAX_QUERY_SECONDS
        )
        # The headroom lets a sort carry a row whose one value is at the cap. It is at
        # most the cap itself, so no value is ever built past twice max_result_bytes.
        self._read_factory = _length_limited_connection(
            min(
                self._max_result_bytes + min(self._max_result_bytes, _RECORD_HEADROOM),
                _SQLITE_MAX_LENGTH,
            )
        )

    def _validate_sql(self, sql: str, read_only: bool) -> None:
        """Parse and validate SQL. Raises ScopeViolation on policy violations.

        Checks:
        - No ATTACH, DETACH, PRAGMA, DROP, or unknown Command statements
        - No multi-statement batches
        - Read-only mode: only SELECT/WITH...SELECT allowed
        """
        statements = sqlglot.parse(sql, dialect="sqlite")

        if len(statements) > 1:
            raise ScopeViolation("Multi-statement SQL batches are not allowed")

        if not statements or statements[0] is None:
            raise ScopeViolation("Empty or unparseable SQL statement")

        stmt = statements[0]

        if isinstance(stmt, _BLOCKED_STATEMENT_TYPES):
            raise ScopeViolation(f"{type(stmt).__name__} statements are not allowed")

        for node in stmt.walk():
            if isinstance(node, exp.Command):
                cmd_name = str(node.this).upper()
                if cmd_name in ("PRAGMA", "ATTACH", "DETACH"):
                    raise ScopeViolation(f"{cmd_name} statements are not allowed")

        if read_only and not isinstance(stmt, exp.Select | exp.With):
            raise ScopeViolation(
                f"Read-only mode: only SELECT statements are allowed, got {type(stmt).__name__}"
            )

    async def _bound_time(self, conn: aiosqlite.Connection) -> None:
        """Abort any statement on ``conn`` still running ``max_query_seconds`` from now."""
        deadline = time.monotonic() + self._max_seconds

        def _past_deadline() -> int:
            return 1 if time.monotonic() > deadline else 0

        await conn.set_progress_handler(_past_deadline, _PROGRESS_INTERVAL)

    def _timeout(self) -> TimeoutError:
        return TimeoutError(
            f"statement aborted: it ran longer than max_query_seconds ({self._max_seconds:g})"
        )

    async def _execute(self, sql: str, params: tuple = ()) -> dict[str, Any]:
        rows: list[dict[str, Any]] = []
        total = 0
        truncated = False
        async with aiosqlite.connect(
            self._db_file, factory=self._read_factory, timeout=self._max_seconds
        ) as conn:
            conn.row_factory = aiosqlite.Row
            await self._bound_time(conn)
            try:
                cursor = await conn.execute(sql, params)
                # One row at a time, counted as it arrives: a batch fetch would build
                # every row of the batch (up to max_rows values of max_result_bytes
                # each) before the byte cap saw any of them.
                while (row := await cursor.fetchone()) is not None:
                    # A row past max_rows tells a full result from a truncated one.
                    if len(rows) == self._max_rows:
                        truncated = True
                        break
                    record = dict(row)
                    size = sum(_value_bytes(v) for v in record.values())
                    if total + size > self._max_result_bytes:
                        truncated = True
                        break
                    total += size
                    rows.append(record)
            except sqlite3.OperationalError as exc:
                if str(exc) == "interrupted":
                    raise self._timeout() from None
                raise
        return {"rows": rows, "truncated": truncated}

    async def _execute_write(self, sql: str, params: tuple = ()) -> int:
        # The progress handler doesn't run while SQLite waits on another connection's
        # lock, so that wait gets its own bound (the busy timeout) of the same length.
        async with aiosqlite.connect(self._db_file, timeout=self._max_seconds) as conn:
            await self._bound_time(conn)
            try:
                cursor = await conn.execute(sql, params)
            except sqlite3.OperationalError as exc:
                if str(exc) == "interrupted":
                    raise self._timeout() from None
                raise
            await conn.commit()
            return cursor.rowcount

    @tool(mode="read")
    async def query(self, sql: str) -> dict[str, Any]:
        """Execute a SELECT query against this agent's database file.

        Results are bounded: at most max_rows rows and max_result_bytes of data
        (configured per manifest), and a statement running past max_query_seconds
        is aborted with an error.

        Args:
            sql: A SELECT statement.

        Returns:
            {"rows": [row dicts], "truncated": true if rows were left out by a limit}.
        """
        # sqlglot parses in a worker thread: its cost grows with the input, and the
        # event loop serves every other module on this broker.
        await asyncio.to_thread(self._validate_sql, sql, True)
        return await self._execute(sql)

    @tool(mode="read")
    async def list_tables(self) -> list[str]:
        """List tables in this agent's database file.

        Returns:
            List of table names.
        """
        async with aiosqlite.connect(self._db_file, factory=self._read_factory) as conn:
            cursor = await conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            )
            rows = await cursor.fetchall()
            return [row[0] for row in rows]

    @tool(mode="write")
    async def execute(self, sql: str) -> int:
        """Execute an INSERT, UPDATE, or DELETE against this agent's database file.

        Args:
            sql: An INSERT/UPDATE/DELETE statement.

        Returns:
            Number of rows affected.
        """
        await asyncio.to_thread(self._validate_sql, sql, False)
        return await self._execute_write(sql)

    @tool(mode="write")
    async def create_table(self, name: str, columns: dict[str, str]) -> bool:
        """Create a table in this agent's database file.

        Args:
            name: Table name. Must be a valid Python identifier.
            columns: Dict mapping column names (identifiers) to types from the
                allowlist. Unknown types are rejected.

        Returns:
            True on success.
        """
        if not name.isidentifier():
            raise ValueError(f"Invalid table name: {name!r}")

        for col_name, col_type in columns.items():
            if not col_name.isidentifier():
                raise ValueError(f"Invalid column name: {col_name!r}")
            normalized = " ".join(col_type.upper().split())
            if normalized not in _ALLOWED_COL_TYPES:
                raise ValueError(
                    f"Invalid column type: {col_type!r}. Allowed types: "
                    f"{sorted(_ALLOWED_COL_TYPES)}"
                )

        col_defs = ", ".join(
            f"{col_name} {' '.join(col_type.upper().split())}"
            for col_name, col_type in columns.items()
        )
        sql = f"CREATE TABLE IF NOT EXISTS {name} ({col_defs})"
        await self._execute_write(sql)
        return True

"""sqlite read bounds: rows, bytes and seconds.

Units: ``max_rows`` counts result rows; ``max_result_bytes`` counts UTF-8 text and
blob bytes plus 8 per number, and also caps any single value SQLite may build;
``max_query_seconds`` is wall-clock time from the start of the statement.
"""

from __future__ import annotations

import asyncio
import threading
import time
import tracemalloc

import pytest

pytest.importorskip("aiosqlite")

from scoped_mcp.identity import AgentContext
from scoped_mcp.modules import sqlite as sqlite_mod
from scoped_mcp.modules.sqlite import SqliteModule

_INFINITE = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c"


@pytest.fixture
def watchdog(monkeypatch: pytest.MonkeyPatch):
    """Interrupt every connection the module opens 3 s after the test starts.

    Without a working time bound, the statements below never end, and a test that
    hangs is worse than one that fails. The watchdog ends them; the elapsed-time
    assertion then fails, because the abort came from here and not from the module.
    """
    import aiosqlite

    conns: list = []
    real_connect = aiosqlite.connect

    def _capturing(*a, **kw):
        conn = real_connect(*a, **kw)
        conns.append(conn)
        return conn

    monkeypatch.setattr(sqlite_mod.aiosqlite, "connect", _capturing)
    stop = threading.Event()

    def _run() -> None:
        if not stop.wait(3):
            for conn in conns:
                try:
                    conn._conn.interrupt()
                except Exception:  # closed earlier in the test, or never opened
                    pass

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    yield
    stop.set()


def _mod(tmp_path, agent_ctx: AgentContext, **cfg) -> SqliteModule:
    return SqliteModule(
        agent_ctx=agent_ctx, credentials={}, config={"db_dir": str(tmp_path), **cfg}
    )


def test_defaults(tmp_path, agent_ctx: AgentContext) -> None:
    mod = _mod(tmp_path, agent_ctx)
    assert mod._max_rows == 1000
    assert mod._max_result_bytes == 10 * 1024 * 1024
    assert mod._max_seconds == 10.0


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("max_rows", 0),
        ("max_rows", "5"),
        ("max_rows", True),
        ("max_result_bytes", -1),
        ("max_result_bytes", 2**31),  # audit F-05: past a C int, setlimit overflows
        ("max_result_bytes", 1_000_000_001),  # past SQLite's hard limit, silently clamped
        ("max_query_seconds", 0),
        ("max_query_seconds", float("inf")),
        ("max_query_seconds", float("nan")),
        ("max_query_seconds", "1"),
    ],
)
def test_bad_limit_is_refused(tmp_path, agent_ctx: AgentContext, key: str, bad: object) -> None:
    with pytest.raises(ValueError, match=key):
        _mod(tmp_path, agent_ctx, **{key: bad})


@pytest.mark.asyncio
async def test_infinite_recursive_cte_returns_max_rows_marked_truncated(
    tmp_path, agent_ctx: AgentContext
) -> None:
    mod = _mod(tmp_path, agent_ctx, max_rows=5)
    result = await mod.query(_INFINITE)
    assert result == {"rows": [{"x": i} for i in range(1, 6)], "truncated": True}


@pytest.mark.asyncio
async def test_result_at_max_rows_is_not_truncated(tmp_path, agent_ctx: AgentContext) -> None:
    mod = _mod(tmp_path, agent_ctx, max_rows=3)
    result = await mod.query(
        "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 3) "
        "SELECT x FROM c"
    )
    assert result == {"rows": [{"x": 1}, {"x": 2}, {"x": 3}], "truncated": False}


@pytest.mark.asyncio
async def test_result_bytes_cap_truncates_at_a_row_boundary(
    tmp_path, agent_ctx: AgentContext
) -> None:
    # Each row is one 10-byte text value ("€" is 3 bytes: 3*3 + 1 = 10).
    mod = _mod(tmp_path, agent_ctx, max_result_bytes=25)
    result = await mod.query(
        "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5) "
        "SELECT '€€€x' AS v FROM c"
    )
    assert result == {"rows": [{"v": "€€€x"}] * 2, "truncated": True}


@pytest.mark.asyncio
async def test_rows_past_the_byte_cap_are_never_built(tmp_path, agent_ctx: AgentContext) -> None:
    """The byte cap bounds memory, not only the returned list.

    51 rows of a 190 kB value against a 200 kB cap: fetched in one batch, all 51 are
    built (about 9.7 MB) before the cap sees the second. Fetched row by row, at most
    two exist at once.
    """
    mod = _mod(tmp_path, agent_ctx, max_rows=50, max_result_bytes=200_000)
    tracemalloc.start()
    try:
        result = await mod.query(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 51) "
            "SELECT zeroblob(190000) AS b FROM c"
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(result["rows"]) == 1
    assert result["truncated"] is True
    assert peak < 2_000_000


@pytest.mark.asyncio
async def test_single_value_over_the_byte_cap_is_never_built(
    tmp_path, agent_ctx: AgentContext
) -> None:
    mod = _mod(tmp_path, agent_ctx, max_result_bytes=1024)
    with pytest.raises(Exception, match="too big"):
        await mod.query("SELECT randomblob(4096) AS b")


@pytest.mark.asyncio
async def test_value_cap_does_not_apply_to_writes(tmp_path, agent_ctx: AgentContext) -> None:
    """The per-value limit is on the read connection only; stored data is the operator's."""
    mod = _mod(tmp_path, agent_ctx, max_result_bytes=1024)
    await mod.create_table("t", {"b": "BLOB"})
    assert await mod.execute("INSERT INTO t (b) VALUES (randomblob(4096))") == 1


@pytest.mark.asyncio
async def test_slow_query_is_aborted_past_the_time_bound(
    tmp_path, agent_ctx: AgentContext, watchdog: None
) -> None:
    mod = _mod(tmp_path, agent_ctx, max_query_seconds=0.3)
    start = time.monotonic()
    with pytest.raises(TimeoutError, match="max_query_seconds"):
        await mod.query(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c"
        )
    assert time.monotonic() - start < 2


@pytest.mark.asyncio
async def test_slow_write_is_aborted_past_the_time_bound(
    tmp_path, agent_ctx: AgentContext, watchdog: None
) -> None:
    mod = _mod(tmp_path, agent_ctx, max_query_seconds=0.3)
    await mod.create_table("t", {"x": "INTEGER"})
    start = time.monotonic()
    with pytest.raises(TimeoutError, match="max_query_seconds"):
        await mod.execute(
            "INSERT INTO t (x) WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
            "SELECT x FROM c"
        )
    assert time.monotonic() - start < 2
    assert (await mod.query("SELECT count(*) AS n FROM t"))["rows"] == [{"n": 0}]


@pytest.mark.asyncio
async def test_sql_parse_runs_off_the_event_loop(
    tmp_path, agent_ctx: AgentContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow parse must not stall the loop that serves every other module."""
    import sqlglot

    real_parse = sqlglot.parse

    def _slow_parse(*a, **kw):
        time.sleep(0.5)
        return real_parse(*a, **kw)

    monkeypatch.setattr(sqlite_mod.sqlglot, "parse", _slow_parse)
    mod = _mod(tmp_path, agent_ctx)
    ticks = 0

    async def _ticker() -> None:
        nonlocal ticks
        while True:
            await asyncio.sleep(0.02)
            ticks += 1

    task = asyncio.create_task(_ticker())
    try:
        await mod.query("SELECT 1 AS x")
    finally:
        task.cancel()
    assert ticks >= 10, "the event loop was blocked while sqlglot parsed"


def test_max_result_bytes_at_sqlites_hard_limit_is_accepted(
    tmp_path, agent_ctx: AgentContext
) -> None:
    assert _mod(tmp_path, agent_ctx, max_result_bytes=1_000_000_000)._max_result_bytes == (
        1_000_000_000
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("order", ["ORDER BY n", "ORDER BY n DESC", "ORDER BY b", "GROUP BY n", ""])
async def test_rows_within_the_byte_cap_survive_a_sort(
    tmp_path, agent_ctx: AgentContext, order: str
) -> None:
    """CR-10: the sorter's record holds a header too, so a value at the cap needs headroom."""
    mod = _mod(tmp_path, agent_ctx, max_result_bytes=1024)
    await mod.create_table("t", {"b": "BLOB", "n": "INTEGER"})
    await mod.execute("INSERT INTO t (b, n) VALUES (zeroblob(1024), 1), (zeroblob(1024), 2)")
    # One row is exactly the cap (1024 blob bytes), so the second is cut at the boundary.
    result = await mod.query(f"SELECT b FROM t {order}")
    assert [len(r["b"]) for r in result["rows"]] == [1024]
    assert result["truncated"] is True


@pytest.mark.asyncio
async def test_a_wait_on_another_connections_lock_ends_at_the_time_bound(
    tmp_path, agent_ctx: AgentContext
) -> None:
    """CR-11: the progress handler doesn't run during a busy wait; the busy timeout does."""
    import sqlite3

    mod = _mod(tmp_path, agent_ctx, max_query_seconds=0.3)
    await mod.create_table("t", {"x": "INTEGER"})
    holder = sqlite3.connect(mod._db_file, isolation_level=None)
    try:
        holder.execute("BEGIN EXCLUSIVE")
        start = time.monotonic()
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            await mod.execute("INSERT INTO t (x) VALUES (1)")
        assert time.monotonic() - start < 2  # the default busy timeout is 5 s
    finally:
        holder.execute("ROLLBACK")
        holder.close()

"""Every built-in module's read and write tool sets, as a literal table.

The table is written out on purpose rather than derived from the ``@tool``
decorators: a decorator retagged from ``write`` to ``read`` is exactly the change
this has to catch, and a derived expectation would move with it. Adding or
retagging a tool means editing this table, which is the review point.

``mcp_proxy`` is left out: its tools come from the upstream at runtime.
"""

from __future__ import annotations

import pytest

from scoped_mcp.modules._base import ToolModule
from scoped_mcp.registry import _discover_module_classes

# module name -> (read tools, write-only tools). Write mode serves both sets.
EXPECTED: dict[str, tuple[set[str], set[str]]] = {
    "filesystem": ({"read_file", "list_dir"}, {"write_file", "delete_file"}),
    "sqlite": ({"query", "list_tables"}, {"execute", "create_table"}),
    "ntfy": (set(), {"send"}),
    "smtp": (set(), {"send"}),
    "matrix": (set(), {"send"}),
    "slack_webhook": (set(), {"send"}),
    "discord_webhook": (set(), {"send"}),
    "http_proxy": ({"get"}, {"post", "put", "delete"}),
    "grafana": (
        {"list_dashboards", "get_dashboard", "list_datasources", "query_datasource"},
        {"create_dashboard", "update_dashboard", "delete_dashboard", "create_alert_rule"},
    ),
    "influxdb": (
        {"query", "list_measurements", "get_schema"},
        {"write_points", "create_bucket", "delete_points"},
    ),
}
RUNTIME_TOOLS = {"mcp_proxy"}


@pytest.fixture(scope="module")
def classes() -> dict[str, type[ToolModule]]:
    discovered, failed = _discover_module_classes()
    assert failed == {}, f"built-in modules failed to import: {failed}"
    return discovered


def _names(cls: type[ToolModule], mode: str) -> set[str]:
    # get_tool_methods reads only the class, so no config or credentials are needed.
    instance = object.__new__(cls)
    return {m.__name__ for m in instance.get_tool_methods(mode)}  # type: ignore[arg-type]


def test_the_table_covers_every_built_in_module(classes: dict[str, type[ToolModule]]) -> None:
    assert set(classes) - RUNTIME_TOOLS == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_read_mode_serves_exactly_the_read_tools(
    classes: dict[str, type[ToolModule]], name: str
) -> None:
    reads, _ = EXPECTED[name]
    assert _names(classes[name], "read") == reads


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_write_mode_serves_the_read_and_write_tools(
    classes: dict[str, type[ToolModule]], name: str
) -> None:
    reads, writes = EXPECTED[name]
    assert _names(classes[name], "write") == reads | writes

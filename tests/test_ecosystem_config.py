"""ecosystem.config.js: every PM2 app sees only its own env block.

Without ``filter_env``, ``pm2 start ecosystem.config.js`` merges the starting shell's
whole environment into every broker and its stdio children, and ``pm2 save`` keeps it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

CONFIG = Path(__file__).resolve().parents[1] / "ecosystem.config.js"


@pytest.fixture(scope="module")
def apps() -> list[dict]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    out = subprocess.run(
        [node, "-e", "process.stdout.write(JSON.stringify(require(process.argv[1]).apps))", CONFIG],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(out.stdout)


def test_there_are_apps(apps: list[dict]) -> None:
    assert apps, "ecosystem.config.js declares no apps"


def test_every_app_filters_the_starting_environment(apps: list[dict]) -> None:
    unfiltered = [a["name"] for a in apps if a.get("filter_env") is not True]
    assert unfiltered == []


def test_every_app_declares_what_the_launcher_and_its_children_need(apps: list[dict]) -> None:
    for app in apps:
        env = app["env"]
        assert set(env) == {"AGENT_TYPE", "SCOPED_MCP_HTTP_PORT", "HOME", "PATH"}, app["name"]
        assert app["name"] == f"scoped-mcp-{env['AGENT_TYPE']}"
        assert env["SCOPED_MCP_HTTP_PORT"].isdigit()

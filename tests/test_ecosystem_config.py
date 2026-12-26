"""ecosystem.config.js: every PM2 app sees only its own env block.

Without ``filter_env``, ``pm2 start ecosystem.config.js`` merges the starting shell's
whole environment into every broker and its stdio children, and ``pm2 save`` keeps it.
"""

from __future__ import annotations

import json
import os
import re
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
    # [""], not true: PM2 filters only when filter_env.length > 0 (CR-06).
    unfiltered = [a["name"] for a in apps if a.get("filter_env") != [""]]
    assert unfiltered == []


def test_filter_env_is_the_array_form_without_node() -> None:
    """Runs where node doesn't (audit F-09d): one app template, array form, no `true`."""
    text = CONFIG.read_text()
    assert len(re.findall(r'^\s*filter_env:\s*\[""\],\s*$', text, re.M)) == 1
    assert not re.search(r"^\s*filter_env:\s*true", text, re.M)


@pytest.fixture(scope="module")
def pm2_common() -> Path:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    root = subprocess.run(
        [
            node,
            "-e",
            "process.stdout.write(require('child_process')"
            ".execSync('npm root -g').toString().trim())",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout
    common = Path(root) / "pm2" / "lib" / "Common.js"
    if not common.is_file():
        pytest.skip("pm2 is not installed globally")
    return common


def test_pm2_drops_the_starting_shells_environment(pm2_common: Path) -> None:
    """Drive PM2's own prepareAppConf: an ambient variable must not reach the app."""
    script = (
        "const C = require(process.argv[1]);"
        "const apps = require(process.argv[2]).apps;"
        "const out = apps.map(a => { const r = C.prepareAppConf({cwd: '/tmp'},"
        " Object.assign({}, a, {script: '/bin/true'}));"
        " if (r instanceof Error) throw r; return r.env; });"
        "process.stdout.write(JSON.stringify(out));"
    )
    out = subprocess.run(
        [shutil.which("node"), "-e", script, str(pm2_common), str(CONFIG)],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
        env={**os.environ, "SCOPED_MCP_AMBIENT_SENTINEL": "leaked"},
    )
    for env in json.loads(out.stdout):
        assert "SCOPED_MCP_AMBIENT_SENTINEL" not in env
        assert set(env) == {"AGENT_TYPE", "SCOPED_MCP_HTTP_PORT", "HOME", "PATH"}


def test_every_app_declares_what_the_launcher_and_its_children_need(apps: list[dict]) -> None:
    for app in apps:
        env = app["env"]
        assert set(env) == {"AGENT_TYPE", "SCOPED_MCP_HTTP_PORT", "HOME", "PATH"}, app["name"]
        assert app["name"] == f"scoped-mcp-{env['AGENT_TYPE']}"
        assert env["SCOPED_MCP_HTTP_PORT"].isdigit()

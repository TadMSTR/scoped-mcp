"""The registry applies the security wiring to every tool it registers (vikunja#1219).

Middleware (HITL, rate limits, argument filters) and the manifest's read/write mode are
applied in ``_register_module_tools``, which runs twice in a module's life: at startup,
and again from the self-heal retry when a module that failed to initialise recovers.
Each test here calls a tool through the server, not on the module instance.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from typing import Any, ClassVar
from unittest.mock import patch

import pytest
import structlog
from fastmcp import Client
from fastmcp.exceptions import ToolError

from scoped_mcp import module_selfheal, ops_alert, registry
from scoped_mcp.contrib.arg_filter import ArgumentFilterMiddleware
from scoped_mcp.identity import AgentContext
from scoped_mcp.manifest import Manifest
from scoped_mcp.modules._base import ToolModule, tool
from scoped_mcp.registry import build_server


class _WiringModule(ToolModule):
    name = "wiring"
    scoping = None
    required_credentials: ClassVar[list[str]] = []
    optional_credentials: ClassVar[list[str]] = []

    @tool(mode="read")
    async def ping(self, body: str = "") -> str:
        return "pong"

    @tool(mode="write")
    async def poke(self, body: str = "") -> str:
        return "poked"


class _RecordingMiddleware:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def __call__(self, agent_ctx: Any, tool_name: str, kwargs: dict, call_next: Any) -> Any:
        self.calls.append((agent_ctx.agent_id, tool_name))
        return await call_next()


def _text(result: Any) -> str:
    return result.content[0].text


def _manifest(mode: str, **module: Any) -> Manifest:
    return Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"mod": {"type": "wiring", "mode": mode, "config": {}, **module}},
        }
    )


def _build(agent_ctx: AgentContext, manifest: Manifest, **kwargs: Any) -> Any:
    with patch(
        "scoped_mcp.registry._discover_module_classes",
        return_value=({"wiring": _WiringModule, "flaky": _FlakyModule}, {}),
    ):
        return build_server(agent_ctx, manifest, **kwargs)


def _block_filter(agent_ctx: AgentContext) -> ArgumentFilterMiddleware:
    return ArgumentFilterMiddleware(
        rules=[{"name": "no-drop", "pattern": "DROP", "fields": ["body"], "action": "block"}],
        agent_id=agent_ctx.agent_id,
    )


# ── Middleware applied at startup registration ───────────────────────────────


async def test_middleware_runs_on_every_tool_call(agent_ctx: AgentContext) -> None:
    recorder = _RecordingMiddleware()
    server = _build(agent_ctx, _manifest("write"), middleware=[recorder])

    async with Client(server) as client:
        await client.call_tool("mod_ping", {})
        await client.call_tool("mod_poke", {})

    assert recorder.calls == [("test-agent-1", "mod_ping"), ("test-agent-1", "mod_poke")]


async def test_argument_filter_blocks_through_the_server(agent_ctx: AgentContext) -> None:
    server = _build(agent_ctx, _manifest("write"), middleware=[_block_filter(agent_ctx)])

    async with Client(server) as client:
        assert _text(await client.call_tool("mod_poke", {"body": "fine"})) == "poked"
        with pytest.raises(ToolError, match="argument filter policy"):
            await client.call_tool("mod_poke", {"body": "DROP everything"})


async def test_no_middleware_leaves_tools_unwrapped(agent_ctx: AgentContext) -> None:
    from scoped_mcp.middleware import MiddlewareChain

    with patch.object(MiddlewareChain, "wrap", autospec=True) as wrap:
        server = _build(agent_ctx, _manifest("write"), middleware=None)
    wrap.assert_not_called()

    async with Client(server) as client:
        assert _text(await client.call_tool("mod_poke", {"body": "DROP"})) == "poked"


# ── Mode honoured ─────────────────────────────────────────────────────────────


async def test_read_mode_module_does_not_register_write_tools(agent_ctx: AgentContext) -> None:
    server = _build(agent_ctx, _manifest("read"))

    names = {t.name for t in await server.list_tools()}
    assert "mod_ping" in names
    assert "mod_poke" not in names

    async with Client(server) as client:
        with pytest.raises(ToolError):
            await client.call_tool("mod_poke", {})


async def test_write_mode_module_registers_both(agent_ctx: AgentContext) -> None:
    server = _build(agent_ctx, _manifest("write"))

    names = {t.name for t in await server.list_tools()}
    assert {"mod_ping", "mod_poke"} <= names


# ── Middleware and mode applied on the self-heal registration path ───────────


class _FlakyModule(_WiringModule):
    """Fails to initialise until ``healthy`` is set, then recovers via self-heal."""

    name = "flaky"
    healthy: ClassVar[bool] = False

    def __init__(self, agent_ctx: Any, credentials: dict, config: dict) -> None:
        super().__init__(agent_ctx, credentials, config)
        if not type(self).healthy:
            raise ConnectionRefusedError("dependency not up yet")


@pytest.fixture
def fast_selfheal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test-speed backoff, alerts recorded instead of sent, and a fresh flaky flag."""
    real_cls = module_selfheal.ModuleSelfHealer

    def _fast(*args: Any, **kwargs: Any) -> Any:
        kwargs.setdefault("base_delay", 0.05)
        kwargs.setdefault("max_delay", 0.2)
        return real_cls(*args, **kwargs)

    async def _no_alert(event: str, detail: dict) -> bool:
        return True

    monkeypatch.setattr(registry, "ModuleSelfHealer", _fast)
    monkeypatch.setattr(ops_alert, "send_ops_alert", _no_alert)
    monkeypatch.setattr(_FlakyModule, "healthy", False)


def _recover(client: Any) -> None:
    _FlakyModule.healthy = True
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if client.get("/health").status_code == 200:
            return
        time.sleep(0.05)
    pytest.fail("flaky module never recovered")


def test_selfheal_registration_applies_middleware(
    agent_ctx: AgentContext, fast_selfheal: None
) -> None:
    from starlette.testclient import TestClient

    recorder = _RecordingMiddleware()
    manifest = Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"heal": {"type": "flaky", "mode": "write", "config": {}}},
        }
    )
    server = _build(
        agent_ctx,
        manifest,
        middleware=[recorder, _block_filter(agent_ctx)],
        transport="http",
    )

    with TestClient(server.http_app()) as client:
        _recover(client)
        result = client.portal.call(server.call_tool, "heal_poke", {"body": "fine"})
        assert _text(result) == "poked"
        with pytest.raises(Exception, match="argument filter policy"):
            client.portal.call(server.call_tool, "heal_poke", {"body": "DROP it"})

    assert recorder.calls == [("test-agent-1", "heal_poke"), ("test-agent-1", "heal_poke")]


def test_selfheal_registration_honours_read_mode(
    agent_ctx: AgentContext, fast_selfheal: None
) -> None:
    from starlette.testclient import TestClient

    manifest = Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"heal": {"type": "flaky", "mode": "read", "config": {}}},
        }
    )
    server = _build(agent_ctx, manifest, transport="http")

    with TestClient(server.http_app()) as client:
        _recover(client)
        names = {t.name for t in client.portal.call(server.list_tools)}

    assert "heal_ping" in names
    assert "heal_poke" not in names


def test_flaky_module_really_failed_at_startup(
    agent_ctx: AgentContext, fast_selfheal: None
) -> None:
    """Guard: the self-heal tests above only prove something if the first build failed."""
    manifest = Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"heal": {"type": "flaky", "mode": "write", "config": {}}},
        }
    )
    server = _build(agent_ctx, manifest, transport="http")

    assert not any(t.name.startswith("heal_") for t in asyncio.run(server.list_tools()))


# ── signing enforce reaches the /hitl/approve route (build_server) ───────────
# register_hitl_routes' allow_unsigned_approve was tested directly only. Hardcoding it to
# True in build_server survived: an enforce broker would serve unsigned approvals.

_HITL_AGENT = "test-agent-1"
_HITL_APPROVAL_ID = f"{_HITL_AGENT}.abc123def456"
_HITL_BEARER = "hitl-endpoint-bearer"


def _hitl_manifest(signing: dict[str, Any]) -> Manifest:
    return Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"mod": {"type": "wiring", "mode": "write", "config": {}}},
            "state_backend": {"type": "dragonfly", "url": "redis://127.0.0.1:1"},
            "hitl": {"approval_required": ["mod_poke"], "signing": signing},
        }
    )


def _seeded_state() -> Any:
    import json

    from scoped_mcp.hitl import _otp_key
    from scoped_mcp.state import InProcessBackend

    state = InProcessBackend()
    record = {
        "tool": "mod_poke",
        "agent_id": _HITL_AGENT,
        "args_hash": "deadbeefcafe0001",
        "approval_id": _HITL_APPROVAL_ID,
    }
    state._store[f"hitl:{_HITL_APPROVAL_ID}"] = (json.dumps(record), time.monotonic() + 300)
    state._store[_otp_key(_HITL_APPROVAL_ID)] = ("seed-otp", time.monotonic() + 300)
    return state


def _post_unsigned_approve(agent_ctx: AgentContext, manifest: Manifest, state: Any) -> int:
    from starlette.testclient import TestClient

    server = _build(agent_ctx, manifest, transport="http", state=state)
    with TestClient(server.http_app()) as client:
        return client.post(
            "/hitl/approve",
            json={"approval_id": _HITL_APPROVAL_ID},
            headers={"Authorization": f"Bearer {_HITL_BEARER}"},
        ).status_code


def _preapprovals(state: Any) -> list[str]:
    return [k for k in state._store if ":preapproved:" in k]


def test_build_server_enforce_refuses_unsigned_http_approve(
    agent_ctx: AgentContext, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv("SCOPED_MCP_HITL_TOKEN", _HITL_BEARER)
    state = _seeded_state()
    manifest = _hitl_manifest({"mode": "enforce", "public_key_path": str(tmp_path / "k.pub")})
    status = _post_unsigned_approve(agent_ctx, manifest, state)
    assert status in (404, 405), f"unsigned approve answered {status} under enforce"
    assert _preapprovals(state) == []
    assert f"hitl:{_HITL_APPROVAL_ID}" in state._store


def test_build_server_signing_off_accepts_unsigned_http_approve(
    agent_ctx: AgentContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the same request is accepted with signing off."""
    monkeypatch.setenv("SCOPED_MCP_HITL_TOKEN", _HITL_BEARER)
    state = _seeded_state()
    assert _post_unsigned_approve(agent_ctx, _hitl_manifest({"mode": "off"}), state) == 200
    assert len(_preapprovals(state)) == 1


# ── per-module Vault keys, and the redaction set they join ───────────────────
# The only Vault build_server test used a module with no credentials, so the
# filter_vault_credentials call and the add_redaction_values merge were never reached.


def _fake_secret(prefix: str) -> str:
    """A secret-shaped value made at import time, so no literal needs a scanner exemption."""
    import secrets

    return f"{prefix}-{secrets.token_hex(10)}"


_VAULT_BUNDLE = {
    "alpha_token": _fake_secret("va"),
    "beta_token": _fake_secret("vb"),
    "signing_private_key": _fake_secret("vs"),
}
_ENV_SECRET = _fake_secret("ve")
_MANIFEST_VAR_SECRET = _fake_secret("vm")


class _CredModule(ToolModule):
    """Records the credentials the registry constructs it with."""

    scoping = None
    optional_credentials: ClassVar[list[str]] = []
    seen: ClassVar[dict[str, dict[str, str]]] = {}

    def __init__(self, agent_ctx: Any, credentials: dict[str, str], config: dict) -> None:
        super().__init__(agent_ctx, credentials, config)
        type(self).seen[self.name] = dict(credentials)

    @tool(mode="read")
    async def ping(self) -> str:
        return "pong"


class _AlphaModule(_CredModule):
    name = "alpha"
    required_credentials: ClassVar[list[str]] = ["alpha_token"]


class _BetaModule(_CredModule):
    name = "beta"
    required_credentials: ClassVar[list[str]] = ["beta_token"]


class _VaultSource:
    def __init__(self, **kw: object) -> None:
        pass

    def fetch(self) -> dict[str, str]:
        return dict(_VAULT_BUNDLE)


def _build_vault_server(
    agent_ctx: AgentContext, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    from scoped_mcp import credentials_vault
    from scoped_mcp.audit import configure_value_redaction
    from scoped_mcp.manifest import load_manifest, manifest_env_var_names

    monkeypatch.setenv("WIRING_TEST_API_TOKEN", _ENV_SECRET)
    monkeypatch.setenv("WIRING_TEST_DSN", _MANIFEST_VAR_SECRET)
    path = tmp_path / "m.yaml"
    path.write_text(
        "agent_type: research\n"
        "credentials:\n  source: vault\n  vault:\n    addr: http://127.0.0.1:8200\n"
        "    role_id_env: R\n    secret_id_env: S\n    path: secret/x\n"
        "modules:\n"
        "  alpha:\n    type: alpha\n    config:\n      dsn: ${WIRING_TEST_DSN}\n"
        "  beta:\n    type: beta\n    config: {}\n"
    )
    manifest = load_manifest(str(path))
    # What server.py does before build_server: env plus the manifest's ${VAR} values.
    configure_value_redaction(manifest_env_var_names(str(path)))
    _CredModule.seen.clear()
    with (
        patch.object(credentials_vault, "VaultCredentialSource", _VaultSource),
        patch(
            "scoped_mcp.registry._discover_module_classes",
            return_value=({"alpha": _AlphaModule, "beta": _BetaModule}, {}),
        ),
    ):
        build_server(agent_ctx, manifest, manifest_path=str(path))


def test_vault_modules_receive_only_their_declared_keys(
    agent_ctx: AgentContext, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _build_vault_server(agent_ctx, monkeypatch, tmp_path)
    assert _CredModule.seen == {
        "alpha": {"alpha_token": _VAULT_BUNDLE["alpha_token"]},
        "beta": {"beta_token": _VAULT_BUNDLE["beta_token"]},
    }


def test_module_credentials_join_the_env_manifest_and_vault_redaction_set(
    agent_ctx: AgentContext, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Resolving a module's credentials adds to the set; it must not replace it."""
    from scoped_mcp.audit import _redact_string

    _build_vault_server(agent_ctx, monkeypatch, tmp_path)
    assert _CredModule.seen, "no module was built with credentials"
    for secret in (
        _ENV_SECRET,
        _MANIFEST_VAR_SECRET,
        _VAULT_BUNDLE["signing_private_key"],
        _VAULT_BUNDLE["alpha_token"],
        _VAULT_BUNDLE["beta_token"],
    ):
        assert secret not in _redact_string(f"leaked {secret} here"), secret


# ── the module lifespan's Vault branch ───────────────────────────────────────
# Every _make_module_lifespan test omitted vault_source. Dropping start_renewal() or the
# health-change callback survived, and the health file then read healthy past expiry.


class _StubVaultSource:
    def __init__(self) -> None:
        self.callback: Any = None
        self.renewals = 0
        self.closed = False
        self.health = {"token_healthy": True, "consecutive_failures": 0, "reauth_enabled": True}

    def set_health_change_callback(self, cb: Any) -> None:
        self.callback = cb

    async def start_renewal(self) -> None:
        self.renewals += 1

    def credential_health(self) -> dict:
        return dict(self.health)

    async def close(self) -> None:
        self.closed = True


async def test_lifespan_starts_vault_renewal_and_reports_health_edges(
    agent_ctx: AgentContext, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    import json

    from scoped_mcp.registry import _make_module_lifespan

    health_file = tmp_path / "health.json"
    monkeypatch.setenv("SCOPED_MCP_HEALTH_FILE", str(health_file))
    sent: list[tuple[str, dict]] = []

    async def _record(event: str, detail: dict) -> bool:
        sent.append((event, detail))
        return True

    monkeypatch.setattr(ops_alert, "send_ops_alert", _record)
    source = _StubVaultSource()
    module = _WiringModule(agent_ctx=agent_ctx, credentials={}, config={})
    lifespan = _make_module_lifespan(
        [("mod", module)], vault_source=source, module_health={}, agent_ctx=agent_ctx
    )

    async with lifespan(None):
        assert source.renewals == 1, "start_renewal() was not called"
        assert source.callback is not None, "no credential-health callback was registered"

        degraded = {"token_healthy": False, "consecutive_failures": 3, "reauth_enabled": True}
        await source.callback(degraded)
        written = json.loads(health_file.read_text())
        assert written["healthy"] is False
        assert sent[-1][0] == "vault_credentials_degraded"
        assert sent[-1][1]["agent_id"] == agent_ctx.agent_id

        await source.callback({**degraded, "token_healthy": True, "consecutive_failures": 0})
        assert json.loads(health_file.read_text())["healthy"] is True
        assert sent[-1][0] == "vault_credentials_recovered"

    assert source.closed


# ── a module whose startup() fails is shut down and unregistered (598db27b8b4fd421) ──
# The lifespan used to mark it failed_startup and leave the instance in `started`, its
# tools dispatchable. On a stdio mcp_proxy an agent call then respawned the upstream on
# the old instance, and the healer built a second one: two live upstreams, the first
# never shut down until the process exited.


class _SpawningModule(_WiringModule):
    """Stands in for a stdio proxy: an upstream "process" per instance, counted."""

    name = "spawning"
    startup_ok: ClassVar[bool] = False
    live: ClassVar[set[int]] = set()
    # Every instance built and every shutdown() call, by instance: the healer may retry
    # (and shut down a failed attempt) before startup_ok flips, so a global count isn't
    # fixed (CR-04).
    instances: ClassVar[list[Any]] = []
    shut: ClassVar[list[Any]] = []

    def __init__(self, agent_ctx: Any, credentials: dict, config: dict) -> None:
        super().__init__(agent_ctx, credentials, config)
        self._upstream: int | None = None
        type(self).instances.append(self)

    def _spawn(self) -> None:
        if self._upstream is None:
            self._upstream = id(self)
            type(self).live.add(self._upstream)

    async def startup(self) -> None:
        self._spawn()
        if not type(self).startup_ok:
            # The upstream died during the handshake: not running, nothing to keep.
            type(self).live.discard(self._upstream)
            self._upstream = None
            raise ConnectionResetError("upstream exited during initialize")

    async def shutdown(self) -> None:
        type(self).shut.append(self)
        if self._upstream is not None:
            type(self).live.discard(self._upstream)
            self._upstream = None

    @tool(mode="read")
    async def call(self, body: str = "") -> str:
        self._spawn()  # _reconnect_persistent: a call with no client spawns one
        return "called"


@pytest.fixture
def spawning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_SpawningModule, "startup_ok", False)
    monkeypatch.setattr(_SpawningModule, "live", set())
    monkeypatch.setattr(_SpawningModule, "instances", [])
    monkeypatch.setattr(_SpawningModule, "shut", [])


def test_failed_startup_module_leaves_one_upstream_after_a_call_and_a_heal(
    agent_ctx: AgentContext, fast_selfheal: None, spawning: None
) -> None:
    from starlette.testclient import TestClient

    manifest = Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"up": {"type": "spawning", "mode": "read", "config": {}}},
        }
    )
    with patch(
        "scoped_mcp.registry._discover_module_classes",
        return_value=({"spawning": _SpawningModule}, {}),
    ):
        server = build_server(agent_ctx, manifest, transport="http")

    with TestClient(server.http_app()) as client:
        assert client.get("/health").status_code != 200
        first = _SpawningModule.instances[0]
        shut_after_startup = list(_SpawningModule.shut)
        names_while_failed = {t.name for t in client.portal.call(server.list_tools)}
        # An agent call while the module is failed (FastMCP answers an unknown tool).
        with contextlib.suppress(Exception):
            client.portal.call(server.call_tool, "up_call", {})

        _SpawningModule.startup_ok = True
        deadline = time.monotonic() + 15.0
        while client.get("/health").status_code != 200:
            if time.monotonic() > deadline:
                pytest.fail("spawning module never recovered")
            time.sleep(0.05)
        assert _text(client.portal.call(server.call_tool, "up_call", {})) == "called"
        assert len(_SpawningModule.live) == 1, "a failed instance kept an upstream alive"

        # The failed instance was shut down at once, and its tool was gone until the heal.
        assert any(m is first for m in shut_after_startup)
        assert "up_call" not in names_while_failed

    # Process exit shuts the recovered instance down; no instance is shut twice, and
    # every one the startup or the healer built was shut.
    assert _SpawningModule.live == set()
    shut_ids = [id(m) for m in _SpawningModule.shut]
    assert len(shut_ids) == len(set(shut_ids)), "an instance was shut down twice"
    assert set(shut_ids) == {id(m) for m in _SpawningModule.instances}


# ── an unregister that fails is logged as a failure (F-03) ──────────────────────
# Only KeyError (a tool already absent) is expected from remove_tool. Anything else (a
# FastMCP API change) used to be suppressed, and module_tools_unregistered logged anyway.


def _failed_startup_logs(
    agent_ctx: AgentContext, module_cls: type, remove_tool_error: Exception | None = None
) -> list:
    manifest = Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"up": {"type": module_cls.name, "mode": "read", "config": {}}},
        }
    )
    with patch(
        "scoped_mcp.registry._discover_module_classes",
        return_value=({module_cls.name: module_cls}, {}),
    ):
        server = build_server(agent_ctx, manifest, transport="http")
    from starlette.testclient import TestClient

    with structlog.testing.capture_logs() as logs, contextlib.ExitStack() as stack:
        if remove_tool_error is not None:
            stack.enter_context(
                patch(
                    "fastmcp.server.providers.local_provider.LocalProvider.remove_tool",
                    side_effect=remove_tool_error,
                )
            )
        with TestClient(server.http_app()) as client:
            assert client.get("/health").status_code != 200
    return logs


def test_unregister_failure_is_logged_not_reported_as_success(
    agent_ctx: AgentContext, spawning: None
) -> None:
    logs = _failed_startup_logs(agent_ctx, _SpawningModule, TypeError("api changed"))
    events = [e["event"] for e in logs]
    assert "module_tools_unregistered" not in events
    failed = [e for e in logs if e["event"] == "module_unregister_failed"]
    assert failed and failed[0]["error"] == "TypeError" and failed[0]["removed"] == 0


def test_unregister_counts_the_tools_removed(agent_ctx: AgentContext, spawning: None) -> None:
    logs = _failed_startup_logs(agent_ctx, _SpawningModule)
    done = [e for e in logs if e["event"] == "module_tools_unregistered"]
    assert done and done[0]["removed"] >= 1
    assert not [e for e in logs if e["event"] == "module_unregister_failed"]


# ── module_startup_failed logs the screened error (F-06) ────────────────────────


class _QuotingModule(_SpawningModule):
    name = "quoting"

    async def startup(self) -> None:
        raise RuntimeError("upstream refused https://upstream.example/init?token=qs-leak-4471")


def test_startup_failure_log_is_screened(agent_ctx: AgentContext, spawning: None) -> None:
    logs = _failed_startup_logs(agent_ctx, _QuotingModule)
    failed = [e for e in logs if e["event"] == "module_startup_failed"]
    assert failed and failed[0]["error"].startswith("RuntimeError: ")
    assert "qs-leak-4471" not in json.dumps(logs, default=str)


# ── a failing shutdown logs the error class only (R2-03) ────────────────────────


# Built in pieces so no secret scanner reads a key in this file.
_SHUTDOWN_SENTINEL = "shut-leak" + "-5582"


class _ShutdownQuotingModule(_SpawningModule):
    name = "shutquoting"

    async def shutdown(self) -> None:
        await super().shutdown()
        raise RuntimeError(f"close failed, upstream said {_SHUTDOWN_SENTINEL}")


def test_shutdown_failure_logs_the_error_class_only(
    agent_ctx: AgentContext, spawning: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from starlette.testclient import TestClient

    monkeypatch.setattr(_SpawningModule, "startup_ok", True)
    manifest = Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"up": {"type": "shutquoting", "mode": "read", "config": {}}},
        }
    )
    with patch(
        "scoped_mcp.registry._discover_module_classes",
        return_value=({"shutquoting": _ShutdownQuotingModule}, {}),
    ):
        server = build_server(agent_ctx, manifest, transport="http")
    with structlog.testing.capture_logs() as logs:
        with TestClient(server.http_app()):
            pass
    failed = [e for e in logs if e["event"] == "module_shutdown_error"]
    assert failed and failed[0]["error"] == "RuntimeError"
    assert _SHUTDOWN_SENTINEL not in json.dumps(logs, default=str)


# ── build_server wiring no other test decides ────────────────────────────────


def test_build_server_warns_for_an_argument_filter_field_no_tool_has(
    agent_ctx: AgentContext,
) -> None:
    """a1af01f4c5644e50: build_server must call warn_unmatched_fields on the middleware it
    is given. test_filter_decode_hardening calls that method directly, so deleting the loop
    in build_server left every test green. A rule whose field names no parameter then never
    fires, and nobody is told at startup."""
    mw = ArgumentFilterMiddleware(
        rules=[
            {"name": "typo", "pattern": "DROP", "fields": ["bodyy"], "action": "block"},
            {"name": "fine", "pattern": "DROP", "fields": ["body"], "action": "block"},
        ],
        agent_id=agent_ctx.agent_id,
    )
    with structlog.testing.capture_logs() as logs:
        _build(agent_ctx, _manifest("write"), middleware=[mw])
    warned = [r for r in logs if r["event"] == "argument_filter_field_matches_no_parameter"]
    assert [(r["filter_name"], r["field"]) for r in warned] == [("typo", "bodyy")]


class _KeyedModule(_WiringModule):
    name = "keyed"
    _manifest_key = ""
    built: ClassVar[list[Any]] = []

    def __init__(self, agent_ctx: Any, credentials: dict, config: dict) -> None:
        super().__init__(agent_ctx, credentials, config)
        _KeyedModule.built.append(self)


def test_a_cleanly_started_module_carries_its_manifest_key(agent_ctx: AgentContext) -> None:
    """87de313d063730da: only the retry path's stamp was tested. Without the startup
    stamp, every cleanly started mcp_proxy keeps _manifest_key == "" and never runs its
    before-hooks, so the agent-bus signing hook never fires."""
    _KeyedModule.built.clear()
    manifest = Manifest.model_validate(
        {"agent_type": "research", "modules": {"bus": {"type": "keyed", "config": {}}}}
    )
    with patch(
        "scoped_mcp.registry._discover_module_classes",
        return_value=({"keyed": _KeyedModule}, {}),
    ):
        build_server(agent_ctx, manifest)
    assert len(_KeyedModule.built) == 1
    assert _KeyedModule.built[0]._manifest_key == "bus"


def test_a_started_mcp_proxy_runs_the_before_hook_for_its_manifest_key(
    agent_ctx: AgentContext,
) -> None:
    """87de313d063730da, end to end: a real mcp_proxy built by build_server, a before-hook
    registered for its manifest key, one call through the server. The hook must run and
    its rewrite must reach the upstream."""
    from dataclasses import dataclass
    from unittest.mock import AsyncMock

    from mcp.types import Tool

    from scoped_mcp.hooks import clear_hooks, register_before

    @dataclass
    class _Result:
        data: object
        content: list
        structured_content: object = None
        meta: object = None
        is_error: bool = False

    seen: list[dict] = []

    async def sign(kwargs: dict) -> dict:
        seen.append(dict(kwargs))
        return {**kwargs, "signature": "signed-by-hook"}

    manifest = Manifest.model_validate(
        {
            "agent_type": "research",
            "modules": {"bus": {"type": "mcp_proxy", "config": {"url": "http://127.0.0.1:9/mcp"}}},
        }
    )
    # The local-dependency gate would wait for 127.0.0.1:9 to answer; it is not what this
    # test is about.
    with (
        patch("scoped_mcp.modules.mcp_proxy.Client") as client_cls,
        patch("scoped_mcp.registry._gate_local_dependency"),
    ):
        upstream = AsyncMock()
        upstream.__aenter__ = AsyncMock(return_value=upstream)
        upstream.__aexit__ = AsyncMock(return_value=None)
        upstream.list_tools = AsyncMock(
            return_value=[
                Tool(
                    name="log_event",
                    description="",
                    inputSchema={"type": "object", "properties": {"summary": {"type": "string"}}},
                )
            ]
        )
        upstream.call_tool = AsyncMock(return_value=_Result(data={"ok": True}, content=[]))
        client_cls.return_value = upstream
        # Production always passes middleware (server.py adds SessionAttributionMiddleware),
        # and MiddlewareChain.wrap re-sets the proxied tool's annotations, which Python 3.14's
        # functools.wraps drops. A broker with no middleware is not a shape production builds.
        server = build_server(agent_ctx, manifest, middleware=[_RecordingMiddleware()])

        clear_hooks()
        register_before("bus", "log_event", sign)
        try:

            async def _call() -> None:
                async with Client(server) as client:
                    await client.call_tool("bus_log_event", {"summary": "hello"})

            asyncio.run(_call())
        finally:
            clear_hooks()

    assert seen == [{"summary": "hello"}]
    sent = upstream.call_tool.await_args
    assert sent is not None
    # The hook's rewrite, under its own key, is what the upstream was sent.
    assert sent.args[0] == "log_event"
    assert sent.kwargs["arguments"] == {"summary": "hello", "signature": "signed-by-hook"}

"""http_proxy's per-service credential_key goes through the registry's credential path.

Before this, ``required_credentials`` was an empty class list and the registry read
credentials from the class lists only, so the module started with ``credentials={}``:
the request went out without its Authorization header, and the configured secret
never reached the by-value redaction set. These tests drive the real registry
resolution (env, secrets file, Vault bundle) into a real module instance.
"""

from __future__ import annotations

import os
import secrets
import socket
from typing import Any

import pytest

respx = pytest.importorskip("respx")
from httpx import Response

from scoped_mcp.audit import _redact_string, configure_value_redaction
from scoped_mcp.exceptions import CredentialError
from scoped_mcp.identity import AgentContext
from scoped_mcp.manifest import Manifest
from scoped_mcp.modules.http_proxy import HttpProxyModule
from scoped_mcp.registry import _resolve_module_credentials, build_server

# Built at run time, so the file holds no token-shaped literal to suppress (audit F-08).
_TOKEN = "hp-" + secrets.token_hex(10)
_CONFIG: dict[str, Any] = {
    "allowed_services": [
        {"name": "api", "base_url": "https://api.example.com", "credential_key": "API_TOKEN"},
        {"name": "anon", "base_url": "https://anon.example.com"},
    ]
}


@pytest.fixture(autouse=True)
def _clean_redaction():
    configure_value_redaction(environ={})
    yield
    configure_value_redaction(environ={})


@pytest.fixture
def _public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any):
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    async def _no_pin(host: str) -> str | None:
        return None

    monkeypatch.setattr("scoped_mcp.modules.http_proxy._resolve_and_check", _no_pin)


def _manifest(credentials: dict[str, Any], config: dict[str, Any] = _CONFIG) -> Manifest:
    return Manifest.model_validate(
        {
            "agent_type": "test-agent",
            "credentials": credentials,
            "modules": {"http_proxy": {"mode": "write", "config": config}},
        }
    )


def _vault_credentials() -> dict[str, Any]:
    return {
        "source": "vault",
        "vault": {
            "addr": "http://127.0.0.1:8200",
            "role_id_env": "R",
            "secret_id_env": "S",
            "path": "secret/x",
        },
    }


async def _assert_bearer_sent(module: HttpProxyModule) -> None:
    route = respx.get("https://api.example.com/x").mock(return_value=Response(200, json={}))
    await module.get(service="api", path="/x")
    assert route.calls[0].request.headers.get("Authorization") == f"Bearer {_TOKEN}"


def _resolve(manifest: Manifest, **kw: Any) -> dict[str, str]:
    return _resolve_module_credentials(HttpProxyModule, manifest, config=_CONFIG, **kw)


def test_credential_keys_are_the_configured_service_keys() -> None:
    assert HttpProxyModule.credential_keys(_CONFIG) == (["API_TOKEN"], [])
    assert HttpProxyModule.credential_keys({"allowed_services": [{"name": "a"}]}) == ([], [])


@pytest.mark.parametrize("bad", [{"credential_key": 5}, {"credential_key": ""}])
def test_credential_keys_refuses_a_non_string_key(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="credential_key"):
        HttpProxyModule.credential_keys({"allowed_services": [{"name": "a", **bad}]})


@pytest.mark.asyncio
@respx.mock
async def test_env_credential_is_resolved_sent_and_redacted(
    monkeypatch: pytest.MonkeyPatch, agent_ctx: AgentContext, _public_dns: None
) -> None:
    monkeypatch.setenv("API_TOKEN", _TOKEN)
    creds = _resolve(_manifest({"source": "env"}))
    assert creds == {"API_TOKEN": _TOKEN}
    assert _TOKEN not in _redact_string(f"args: {{'q': '{_TOKEN}'}}")
    await _assert_bearer_sent(HttpProxyModule(agent_ctx, creds, _CONFIG))


@pytest.mark.asyncio
@respx.mock
async def test_file_credential_is_resolved_sent_and_redacted(
    tmp_path, agent_ctx: AgentContext, _public_dns: None
) -> None:
    secrets = tmp_path / "secrets.yml"
    secrets.write_text(f"API_TOKEN: {_TOKEN}\n")
    os.chmod(secrets, 0o600)
    creds = _resolve(_manifest({"source": "file", "path": str(secrets)}))
    assert creds == {"API_TOKEN": _TOKEN}
    # A secrets-file value reaches no redaction set except through the registry.
    assert _TOKEN not in _redact_string(f"args: {{'q': '{_TOKEN}'}}")
    await _assert_bearer_sent(HttpProxyModule(agent_ctx, creds, _CONFIG))


@pytest.mark.asyncio
@respx.mock
async def test_vault_credential_is_resolved_sent_and_redacted(
    agent_ctx: AgentContext, _public_dns: None
) -> None:
    creds = _resolve(_manifest(_vault_credentials()), vault_bundle={"API_TOKEN": _TOKEN})
    assert creds == {"API_TOKEN": _TOKEN}
    assert _TOKEN not in _redact_string(f"args: {{'q': '{_TOKEN}'}}")
    await _assert_bearer_sent(HttpProxyModule(agent_ctx, creds, _CONFIG))


def test_missing_credential_key_fails_naming_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("API_TOKEN", raising=False)
    with pytest.raises(CredentialError, match="API_TOKEN"):
        _resolve(_manifest({"source": "env"}))
    with pytest.raises(CredentialError, match="API_TOKEN"):
        _resolve(_manifest(_vault_credentials()), vault_bundle={"OTHER": "x"})


def test_service_without_credential_key_starts_with_no_credentials() -> None:
    config = {"allowed_services": [{"name": "anon", "base_url": "https://anon.example.com"}]}
    creds = _resolve_module_credentials(
        HttpProxyModule, _manifest({"source": "env"}, config), config=config
    )
    assert creds == {}


def test_module_with_class_level_keys_is_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    """The default credential_keys() is the class lists: other modules resolve as before."""
    from scoped_mcp.modules.discord_webhook import DiscordWebhookModule

    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.example/hook")
    manifest = Manifest.model_validate(
        {"agent_type": "t", "modules": {"discord_webhook": {"config": {}}}}
    )
    creds = _resolve_module_credentials(DiscordWebhookModule, manifest, config={})
    assert creds == {"DISCORD_WEBHOOK_URL": "https://discord.example/hook"}


# ── build_server wiring: the registry hands each module its own manifest config ──


async def _status(server) -> dict:
    from fastmcp import Client

    async with Client(server) as client:
        result = await client.call_tool("scoped_mcp_status", {})
    return result.data


@pytest.mark.asyncio
async def test_build_server_refuses_http_proxy_without_its_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("API_TOKEN", raising=False)
    ctx = AgentContext(agent_id="test-agent", agent_type="test-agent")
    server = build_server(ctx, _manifest({"source": "env"}))
    data = await _status(server)
    health = data["modules"]["http_proxy"]
    assert health["status"] == "failed_init"
    assert "CredentialError" in health["error"] and "API_TOKEN" in health["error"]


@pytest.mark.asyncio
async def test_build_server_resolves_http_proxy_credential_and_redacts_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("API_TOKEN", _TOKEN)
    configure_value_redaction(environ={})
    ctx = AgentContext(agent_id="test-agent", agent_type="test-agent")
    server = build_server(ctx, _manifest({"source": "env"}))
    data = await _status(server)
    assert data["modules"]["http_proxy"]["status"] != "failed_init"
    assert _redact_string(_TOKEN) == "<redacted-value:credential:API_TOKEN>"


# ── CR-09: a credential never goes out over plain http ────────────────────────


@pytest.mark.parametrize("base_url", ["http://api.example.com", "HTTP://api.example.com"])
def test_a_credential_key_on_a_plain_http_service_is_refused(
    agent_ctx: AgentContext, base_url: str
) -> None:
    config = {
        "allowed_services": [{"name": "api", "base_url": base_url, "credential_key": "API_TOKEN"}]
    }
    with pytest.raises(ValueError, match="must be https"):
        HttpProxyModule(agent_ctx=agent_ctx, credentials={"API_TOKEN": _TOKEN}, config=config)


def test_a_plain_http_service_without_a_credential_still_loads(agent_ctx: AgentContext) -> None:
    config = {"allowed_services": [{"name": "anon", "base_url": "http://anon.example.com"}]}
    HttpProxyModule(agent_ctx=agent_ctx, credentials={}, config=config)

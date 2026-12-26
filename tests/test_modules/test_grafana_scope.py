"""grafana folder scoping on the request itself, and the alert-rule datasource allowlist."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

respx = pytest.importorskip("respx")
from httpx import Response

from scoped_mcp.exceptions import ScopeViolation
from scoped_mcp.identity import AgentContext
from scoped_mcp.modules.grafana import GrafanaModule

BASE = "http://grafana.test"
AGENT_FOLDER = "agent-test-agent-1"


def _module(agent_ctx: AgentContext, allowed: list[str] | None = None) -> GrafanaModule:
    config: dict[str, Any] = {}
    if allowed is not None:
        config["allowed_datasources"] = allowed
    return GrafanaModule(
        agent_ctx=agent_ctx,
        credentials={"GRAFANA_URL": BASE, "GRAFANA_SERVICE_ACCOUNT_TOKEN": "EXAMPLE_TOKEN"},
        config=config,
    )


def _folders(*folders: tuple[str, str], r: Any = respx) -> None:
    r.get(f"{BASE}/api/folders").mock(
        return_value=Response(200, json=[{"uid": u, "title": t} for u, t in folders])
    )


# ── _ensure_folder matches on the agent's own title ───────────────────────────


@pytest.mark.asyncio
@respx.mock
async def test_ensure_folder_skips_a_foreign_folder_listed_first(agent_ctx: AgentContext) -> None:
    _folders(("foreign-uid", "agent-someone-else"), ("mine-uid", AGENT_FOLDER))
    mod = _module(agent_ctx)
    async with httpx.AsyncClient() as client:
        assert await mod._ensure_folder(client) == "mine-uid"


@pytest.mark.asyncio
@respx.mock
async def test_ensure_folder_creates_its_own_when_only_a_foreign_one_exists(
    agent_ctx: AgentContext,
) -> None:
    _folders(("foreign-uid", "agent-someone-else"))
    create = respx.post(f"{BASE}/api/folders").mock(
        return_value=Response(200, json={"uid": "new-uid"})
    )
    mod = _module(agent_ctx)
    async with httpx.AsyncClient() as client:
        assert await mod._ensure_folder(client) == "new-uid"
    assert json.loads(create.calls.last.request.content) == {"title": AGENT_FOLDER}


# ── list_dashboards filters on the server, by folder ──────────────────────────


@pytest.mark.asyncio
@respx.mock
async def test_list_dashboards_sends_the_agent_folder_uid(agent_ctx: AgentContext) -> None:
    _folders(("mine-uid", AGENT_FOLDER))
    route = respx.get(f"{BASE}/api/search").mock(return_value=Response(200, json=[]))
    await _module(agent_ctx).list_dashboards()
    params = route.calls.last.request.url.params
    assert params.get("folderUIDs") == "mine-uid"
    assert params.get("type") == "dash-db"


# ── update_dashboard ──────────────────────────────────────────────────────────


def _dashboard(uid: str, folder_uid: str, r: Any = respx) -> None:
    r.get(f"{BASE}/api/dashboards/uid/{uid}").mock(
        return_value=Response(
            200, json={"meta": {"folderUid": folder_uid}, "dashboard": {"uid": uid, "panels": []}}
        )
    )


@pytest.mark.asyncio
async def test_update_dashboard_in_a_foreign_folder_is_refused_and_not_posted(
    agent_ctx: AgentContext,
) -> None:
    with respx.mock(assert_all_called=False) as r:
        _folders(("mine-uid", AGENT_FOLDER), r=r)
        _dashboard("dash-x", "foreign-uid", r=r)
        post = r.post(f"{BASE}/api/dashboards/db").mock(return_value=Response(200, json={}))
        with pytest.raises(ScopeViolation, match="not in the agent folder"):
            await _module(agent_ctx).update_dashboard("dash-x", [{"type": "table"}])
    assert not post.called


@pytest.mark.asyncio
@respx.mock
async def test_update_dashboard_posts_into_the_agent_folder(agent_ctx: AgentContext) -> None:
    _folders(("mine-uid", AGENT_FOLDER))
    _dashboard("dash-1", "mine-uid")
    post = respx.post(f"{BASE}/api/dashboards/db").mock(return_value=Response(200, json={}))
    await _module(agent_ctx).update_dashboard("dash-1", [{"type": "table"}])
    assert json.loads(post.calls.last.request.content)["folderUid"] == "mine-uid"


# ── create_alert_rule: the datasource allowlist ───────────────────────────────


def _datasource(uid: str, name: str, r: Any = respx) -> None:
    r.get(f"{BASE}/api/datasources/uid/{uid}").mock(
        return_value=Response(200, json={"uid": uid, "name": name})
    )


def _rule_route(r: Any = respx):
    return r.post(f"{BASE}/api/v1/provisioning/alert-rules").mock(
        return_value=Response(201, json={"uid": "rule-1"})
    )


def _query(uid: str, ref: str = "A") -> dict[str, Any]:
    return {"refId": ref, "datasourceUid": uid, "model": {"expr": "up"}}


_EXPR = {"refId": "C", "datasourceUid": "__expr__", "model": {"type": "threshold"}}


@pytest.mark.asyncio
async def test_alert_rule_with_a_foreign_datasource_is_refused(agent_ctx: AgentContext) -> None:
    with respx.mock(assert_all_called=False) as r:
        _folders(("mine-uid", AGENT_FOLDER), r=r)
        _datasource("pg-prod", "postgres-prod", r=r)
        route = _rule_route(r)
        with pytest.raises(ScopeViolation, match="not in the agent's allowed_datasources"):
            await _module(agent_ctx, ["prom-agent"]).create_alert_rule(
                "x", {"data": [_query("pg-prod"), _EXPR]}
            )
    assert not route.called


@pytest.mark.asyncio
async def test_alert_rule_with_one_foreign_query_in_a_mixed_list_is_refused(
    agent_ctx: AgentContext,
) -> None:
    with respx.mock(assert_all_called=False) as r:
        _folders(("mine-uid", AGENT_FOLDER), r=r)
        _datasource("prom-1", "prom-agent", r=r)
        _datasource("pg-prod", "postgres-prod", r=r)
        route = _rule_route(r)
        with pytest.raises(ScopeViolation, match="pg-prod"):
            await _module(agent_ctx, ["prom-agent"]).create_alert_rule(
                "x", {"data": [_query("prom-1"), _query("pg-prod", "B"), _EXPR]}
            )
    assert not route.called


@pytest.mark.asyncio
async def test_alert_rule_model_datasource_cannot_name_a_foreign_one(
    agent_ctx: AgentContext,
) -> None:
    """datasourceUid allowed, model.datasource.uid foreign: still refused."""
    query = {
        "refId": "A",
        "datasourceUid": "prom-1",
        "model": {"datasource": {"uid": "pg-prod"}, "rawSql": "SELECT 1"},
    }
    with respx.mock(assert_all_called=False) as r:
        _folders(("mine-uid", AGENT_FOLDER), r=r)
        _datasource("prom-1", "prom-agent", r=r)
        _datasource("pg-prod", "postgres-prod", r=r)
        route = _rule_route(r)
        with pytest.raises(ScopeViolation, match="pg-prod"):
            await _module(agent_ctx, ["prom-agent"]).create_alert_rule("x", {"data": [query]})
    assert not route.called


@pytest.mark.asyncio
@respx.mock
async def test_alert_rule_on_an_allowed_datasource_with_an_expression_is_created(
    agent_ctx: AgentContext,
) -> None:
    _folders(("mine-uid", AGENT_FOLDER))
    _datasource("prom-1", "prom-agent")
    route = _rule_route()
    data = [_query("prom-1"), _EXPR]
    await _module(agent_ctx, ["prom-agent"]).create_alert_rule("x", {"data": data})
    sent = json.loads(route.calls.last.request.content)
    assert sent["data"] == data
    assert sent["folderUID"] == "mine-uid"


@pytest.mark.asyncio
@pytest.mark.parametrize("expr_uid", ["__expr__", "-100"])
@respx.mock
async def test_expression_only_rule_needs_no_allowlist(
    agent_ctx: AgentContext, expr_uid: str
) -> None:
    _folders(("mine-uid", AGENT_FOLDER))
    route = _rule_route()
    expr = {"refId": "C", "datasourceUid": expr_uid, "model": {"type": "math"}}
    await _module(agent_ctx).create_alert_rule("x", {"data": [expr]})
    assert route.called


@pytest.mark.asyncio
async def test_without_an_allowlist_a_datasource_query_is_refused_unlooked_up(
    agent_ctx: AgentContext,
) -> None:
    with respx.mock(assert_all_called=False) as r:
        _folders(("mine-uid", AGENT_FOLDER), r=r)
        lookup = r.get(f"{BASE}/api/datasources/uid/prom-1").mock(
            return_value=Response(200, json={"name": "prom-agent"})
        )
        route = _rule_route(r)
        with pytest.raises(ScopeViolation, match="allowed_datasources"):
            await _module(agent_ctx).create_alert_rule("x", {"data": [_query("prom-1")]})
    assert not route.called and not lookup.called


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("data", "exc"),
    [
        ({"refId": "A"}, ValueError),  # not a list
        (["not-a-dict"], ValueError),
        ([{"refId": "A", "model": {"expr": "up"}}], ScopeViolation),  # names no datasource
        ([{"refId": "A", "datasourceUid": 7}], ValueError),
    ],
)
async def test_malformed_rule_data_is_refused_before_any_request(
    agent_ctx: AgentContext, data: Any, exc: type[Exception]
) -> None:
    with respx.mock(assert_all_called=False) as r:
        route = _rule_route(r)
        folders = r.get(f"{BASE}/api/folders").mock(return_value=Response(200, json=[]))
        with pytest.raises(exc):
            await _module(agent_ctx, ["prom-agent"]).create_alert_rule("x", {"data": data})
    assert not route.called and not folders.called


# ── case variants of the keys the gate reads (audit F-01) ─────────────────────
#
# Grafana decodes the rule with Go's encoding/json: keys match struct fields
# case-insensitively and the last one wins, so a variant beside an allowed exact
# key would be the uid Grafana evaluates.


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "query",
    [
        {"refId": "A", "DatasourceUID": "pg-prod", "model": {}},
        {"refId": "A", "DATASOURCEUID": "pg-prod", "model": {}},
        {"refId": "A", "datasourceUid": "prom-1", "DatasourceUID": "pg-prod"},
        {"refId": "A", "datasourceUid": "prom-1", "datasourceuid": "pg-prod"},
        {"refId": "A", "datasourceUid": "prom-1", "Model": {"datasource": {"uid": "pg-prod"}}},
        {"refId": "A", "datasourceUid": "prom-1", "model": {"Datasource": {"uid": "pg-prod"}}},
        {"refId": "A", "datasourceUid": "prom-1", "model": {"datasource": {"UID": "pg-prod"}}},
        {
            "refId": "A",
            "model": {"datasource": {"uid": "prom-1"}},
            "DatasourceUid": "pg-prod",
        },
        # Go's EqualFold also folds U+017F (long s) to "s"; Python's casefold agrees.
        {"refId": "A", "datasourceUid": "prom-1", "data\u017fourceUid": "pg-prod"},
        {"refId": "A", "datasourceUid": "prom-1", "model": {"data\u017fource": {"uid": "pg-prod"}}},
    ],
)
async def test_a_case_variant_key_is_refused_before_any_request(
    agent_ctx: AgentContext, query: dict[str, Any]
) -> None:
    with respx.mock(assert_all_called=False) as r:
        _folders(("mine-uid", AGENT_FOLDER), r=r)
        lookup = r.get(url__regex=rf"{BASE}/api/datasources/uid/.*").mock(
            return_value=Response(200, json={"name": "prom-agent"})
        )
        route = _rule_route(r)
        with pytest.raises(ScopeViolation, match="only '"):
            await _module(agent_ctx, ["prom-agent"]).create_alert_rule("x", {"data": [query]})
    assert not route.called and not lookup.called


# ── the datasource lookup fails closed (audit F-09a) ──────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        Response(500, text="boom"),
        Response(404, json={"message": "not found"}),
        Response(200, json=["prom-agent"]),  # not an object
        Response(200, text="not json"),
        Response(200, json={"uid": "prom-1"}),  # no name
    ],
)
async def test_a_failed_datasource_lookup_refuses_the_rule(
    agent_ctx: AgentContext, response: Response
) -> None:
    with respx.mock(assert_all_called=False) as r:
        _folders(("mine-uid", AGENT_FOLDER), r=r)
        r.get(f"{BASE}/api/datasources/uid/prom-1").mock(return_value=response)
        route = _rule_route(r)
        with pytest.raises(Exception):  # any refusal, as long as nothing is posted
            await _module(agent_ctx, ["prom-agent"]).create_alert_rule(
                "x", {"data": [_query("prom-1")]}
            )
    assert not route.called


# ── a folder whose title only starts with the agent's (audit F-09b) ───────────


@pytest.mark.asyncio
@respx.mock
async def test_ensure_folder_skips_a_sibling_whose_title_extends_the_agents(
    agent_ctx: AgentContext,
) -> None:
    _folders(("sibling-uid", AGENT_FOLDER + "0"), ("mine-uid", AGENT_FOLDER))
    mod = _module(agent_ctx)
    async with httpx.AsyncClient() as client:
        assert await mod._ensure_folder(client) == "mine-uid"

"""Grafana module — dashboard and alert management, scoped to agent folder.

Scope: proxy-layer folder scoping. Grafana SA tokens are org-scoped (cannot be
folder-scoped at token level), so enforcement is at the proxy layer:

  1. At startup, the proxy creates or verifies the agent's folder (agent-{agent_id}).
  2. On reads: dashboard list filtered to the agent's folderUid.
  3. On writes: agent's folderUid is injected; requests specifying a different
     folderUid are rejected.
  4. On uid lookups: meta.folderUid is verified before proceeding.

Targets Grafana v12+ API. Falls back to v11 endpoints where noted.

Config:
    grafana_url (str): optional override — defaults to GRAFANA_URL credential.
    allowed_datasources (list[str]): optional allowlist of datasource names the
        agent may query via ``query_datasource``. If set, ``list_datasources`` is
        also filtered to this list and ``query_datasource`` rejects anything else.
        If unset or empty, ``query_datasource`` is disabled and ``list_datasources``
        returns all org datasources (legacy behaviour — note that Grafana SA tokens
        are org-scoped, so without an allowlist any agent with a write-mode Grafana
        module can query every datasource the Grafana org has configured).
        The same allowlist bounds ``create_alert_rule``: every query in a rule's
        ``data`` must name an allowed datasource or a server-side expression, and
        with no allowlist only expression-only rules are accepted.

Required credentials:
    GRAFANA_URL: base URL of the Grafana instance (e.g. https://grafana.example.com)
    GRAFANA_SERVICE_ACCOUNT_TOKEN: SA token with folders:read/write, dashboards:read/write
"""

from __future__ import annotations

import re
from typing import Any, ClassVar
from urllib.parse import quote

import httpx

from ..exceptions import ScopeViolation
from ._base import ToolModule, tool

# Grafana UIDs are alphanumeric with -/_, up to 40 chars per convention.
_UID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
# Datasource names are operator-configured but passed via URL path — restrict to a
# conservative character set and encode on use.
_DATASOURCE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9 _.-]{1,64}$")


def _validate_uid(uid: str) -> str:
    if not _UID_PATTERN.fullmatch(uid):
        raise ValueError(f"Invalid Grafana UID: {uid!r}")
    return uid


# Grafana's server-side expression pseudo-datasource: math/reduce/threshold over other
# queries' results. It reads no datasource itself, so it needs no allowlist entry.
_EXPRESSION_DATASOURCE_UIDS = frozenset({"__expr__", "-100"})


def _refuse_case_variants(obj: dict[str, Any], fields: tuple[str, ...], where: str) -> None:
    """Refuse a key that matches one of ``fields`` only when case is ignored.

    Grafana decodes the rule with Go's encoding/json, which matches object keys to
    struct fields case-insensitively (the last matching key wins). A ``DatasourceUID``
    beside an allowed ``datasourceUid`` would be the uid Grafana uses while the
    allowlist read the exact key, so every case variant of a field the gate reads is
    refused outright.
    """
    folded = {f.casefold(): f for f in fields}
    for key in obj:
        field = folded.get(key.casefold()) if isinstance(key, str) else None
        if field is not None and key != field:
            raise ScopeViolation(f"alert rule {where} has key {key!r}; only {field!r} is accepted")


def _rule_datasource_uids(data: Any) -> list[str]:
    """Every datasource uid an alert rule's ``data`` names, in order, duplicates kept.

    Grafana reads ``datasourceUid`` on each query, and some versions also honour
    ``model.datasource.uid``; both are collected so neither can name a datasource the
    other hides. A query naming neither is refused rather than guessed at, and so is a
    case variant of any key on that path (see ``_refuse_case_variants``).
    """
    if not isinstance(data, list):
        raise ValueError("alert rule condition 'data' must be a list of query dicts")
    uids: list[str] = []
    for i, query in enumerate(data):
        if not isinstance(query, dict):
            raise ValueError(f"alert rule data[{i}] must be a dict")
        _refuse_case_variants(query, ("datasourceUid", "model"), f"data[{i}]")
        model = query.get("model")
        if isinstance(model, dict):
            _refuse_case_variants(model, ("datasource",), f"data[{i}].model")
            if isinstance(model.get("datasource"), dict):
                _refuse_case_variants(model["datasource"], ("uid",), f"data[{i}].model.datasource")
        named: list[Any] = []
        if "datasourceUid" in query:
            named.append(query["datasourceUid"])
        model = query.get("model")
        model_ds = model.get("datasource") if isinstance(model, dict) else None
        if isinstance(model_ds, dict) and "uid" in model_ds:
            named.append(model_ds["uid"])
        if not named:
            raise ScopeViolation(f"alert rule data[{i}] names no datasourceUid")
        for uid in named:
            if not isinstance(uid, str):
                raise ValueError(f"alert rule data[{i}] datasource uid must be a string")
            uids.append(uid)
    return uids


def _validate_datasource_name(name: str) -> str:
    if not _DATASOURCE_NAME_PATTERN.fullmatch(name):
        raise ValueError(f"Invalid datasource name: {name!r}")
    return name


class GrafanaModule(ToolModule):
    name: ClassVar[str] = "grafana"
    scoping = None
    required_credentials: ClassVar[list[str]] = [
        "GRAFANA_URL",
        "GRAFANA_SERVICE_ACCOUNT_TOKEN",
    ]

    def __init__(self, agent_ctx, credentials, config):
        super().__init__(agent_ctx, credentials, config)
        self._base_url = (config.get("grafana_url") or credentials["GRAFANA_URL"]).rstrip("/")
        self._token = credentials["GRAFANA_SERVICE_ACCOUNT_TOKEN"]
        self._folder_title = f"agent-{agent_ctx.agent_id}"
        self._folder_uid: str | None = None  # resolved at first use

        allowed = config.get("allowed_datasources") or []
        if not isinstance(allowed, list) or any(not isinstance(x, str) for x in allowed):
            raise ValueError("grafana config 'allowed_datasources' must be a list of strings")
        for name in allowed:
            if not _DATASOURCE_NAME_PATTERN.fullmatch(name):
                raise ValueError(f"grafana config allowed_datasources entry is invalid: {name!r}")
        self._allowed_datasources: frozenset[str] = frozenset(allowed)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"}

    async def _ensure_folder(self, client: httpx.AsyncClient) -> str:
        """Return the agent folder UID, creating the folder if it doesn't exist."""
        if self._folder_uid:
            return self._folder_uid

        # Try to find existing folder
        resp = await client.get(f"{self._base_url}/api/folders", headers=self._headers())
        resp.raise_for_status()
        for folder in resp.json():
            if folder.get("title") == self._folder_title:
                self._folder_uid = folder["uid"]
                return self._folder_uid

        # Create it
        resp = await client.post(
            f"{self._base_url}/api/folders",
            json={"title": self._folder_title},
            headers=self._headers(),
        )
        resp.raise_for_status()
        self._folder_uid = resp.json()["uid"]
        return self._folder_uid

    async def _verify_dashboard_folder(self, client: httpx.AsyncClient, uid: str) -> None:
        """Raise ScopeViolation if the dashboard is not in the agent's folder."""
        _validate_uid(uid)
        folder_uid = await self._ensure_folder(client)
        resp = await client.get(
            f"{self._base_url}/api/dashboards/uid/{quote(uid, safe='')}",
            headers=self._headers(),
        )
        resp.raise_for_status()
        data = resp.json()
        dashboard_folder = data.get("meta", {}).get("folderUid", "")
        if dashboard_folder != folder_uid:
            raise ScopeViolation(
                f"Dashboard '{uid}' is not in the agent folder '{self._folder_title}'"
            )

    @tool(mode="read")
    async def list_dashboards(self) -> list[dict[str, Any]]:
        """List dashboards in the agent's folder.

        Returns:
            List of dashboard metadata dicts.
        """
        async with httpx.AsyncClient(timeout=15.0) as client:
            folder_uid = await self._ensure_folder(client)
            resp = await client.get(
                f"{self._base_url}/api/search",
                params={"type": "dash-db", "folderUIDs": folder_uid},
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    @tool(mode="read")
    async def get_dashboard(self, uid: str) -> dict[str, Any]:
        """Get a dashboard by UID (must be in the agent's folder).

        Args:
            uid: Dashboard UID.

        Returns:
            Dashboard model dict.
        """
        async with httpx.AsyncClient(timeout=15.0) as client:
            await self._verify_dashboard_folder(client, uid)
            resp = await client.get(
                f"{self._base_url}/api/dashboards/uid/{quote(uid, safe='')}",
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    @tool(mode="read")
    async def list_datasources(self) -> list[dict[str, Any]]:
        """List available datasources.

        If ``allowed_datasources`` is configured, the response is filtered to
        names in the allowlist. Otherwise the full org-scoped list is returned.

        Returns:
            List of datasource metadata dicts.
        """
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(
                f"{self._base_url}/api/datasources",
                headers=self._headers(),
            )
            resp.raise_for_status()
            data = resp.json()
        if self._allowed_datasources:
            data = [d for d in data if d.get("name") in self._allowed_datasources]
        return data

    @tool(mode="read")
    async def query_datasource(self, datasource: str, query: str) -> dict[str, Any]:
        """Execute a query against a named datasource.

        The datasource must be listed in the module's ``allowed_datasources``
        config. Without that allowlist, this tool always raises
        ``ScopeViolation`` — Grafana SA tokens are org-scoped so the proxy
        layer is the only place this boundary can be drawn.

        Args:
            datasource: Datasource name.
            query: Query expression (format depends on datasource type).

        Returns:
            Query result dict.
        """
        _validate_datasource_name(datasource)
        if not self._allowed_datasources:
            raise ScopeViolation(
                "query_datasource requires 'allowed_datasources' to be configured; "
                "Grafana SA tokens are org-scoped so this tool is disabled by default."
            )
        if datasource not in self._allowed_datasources:
            raise ScopeViolation(
                f"Datasource '{datasource}' is not in the agent's allowed_datasources"
            )
        async with httpx.AsyncClient(timeout=30.0) as client:
            # Get datasource UID by name
            resp = await client.get(
                f"{self._base_url}/api/datasources/name/{quote(datasource, safe='')}",
                headers=self._headers(),
            )
            resp.raise_for_status()
            ds = resp.json()

            resp = await client.post(
                f"{self._base_url}/api/ds/query",
                json={
                    "queries": [{"datasource": {"uid": ds["uid"]}, "expr": query}],
                },
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    @tool(mode="write")
    async def create_dashboard(self, title: str, panels: list[dict[str, Any]]) -> dict[str, Any]:
        """Create a new dashboard in the agent's folder.

        Args:
            title: Dashboard title.
            panels: List of Grafana panel definitions.

        Returns:
            Created dashboard metadata.
        """
        async with httpx.AsyncClient(timeout=15.0) as client:
            folder_uid = await self._ensure_folder(client)
            payload = {
                "dashboard": {
                    "id": None,
                    "uid": None,
                    "title": title,
                    "panels": panels,
                    "schemaVersion": 38,
                },
                "folderUid": folder_uid,
                "overwrite": False,
            }
            resp = await client.post(
                f"{self._base_url}/api/dashboards/db",
                json=payload,
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    @tool(mode="write")
    async def update_dashboard(self, uid: str, panels: list[dict[str, Any]]) -> dict[str, Any]:
        """Update the panels of an existing dashboard (must be in the agent's folder).

        Args:
            uid: Dashboard UID.
            panels: New panel definitions.

        Returns:
            Updated dashboard metadata.
        """
        async with httpx.AsyncClient(timeout=15.0) as client:
            await self._verify_dashboard_folder(client, uid)
            folder_uid = self._folder_uid

            # Fetch current dashboard to preserve version and other fields
            resp = await client.get(
                f"{self._base_url}/api/dashboards/uid/{quote(uid, safe='')}",
                headers=self._headers(),
            )
            resp.raise_for_status()
            existing = resp.json()
            dashboard = existing["dashboard"]
            dashboard["panels"] = panels

            payload = {
                "dashboard": dashboard,
                "folderUid": folder_uid,
                "overwrite": True,
            }
            resp = await client.post(
                f"{self._base_url}/api/dashboards/db",
                json=payload,
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    @tool(mode="write")
    async def delete_dashboard(self, uid: str) -> bool:
        """Delete a dashboard (must be in the agent's folder).

        Args:
            uid: Dashboard UID.

        Returns:
            True on success.
        """
        async with httpx.AsyncClient(timeout=15.0) as client:
            await self._verify_dashboard_folder(client, uid)
            resp = await client.delete(
                f"{self._base_url}/api/dashboards/uid/{quote(uid, safe='')}",
                headers=self._headers(),
            )
            resp.raise_for_status()
        return True

    async def _check_rule_datasources(self, client: httpx.AsyncClient, data: Any) -> None:
        """Refuse a rule whose queries name a datasource outside ``allowed_datasources``.

        Grafana evaluates a stored rule server-side, with the service account's
        org-wide access, on every evaluation interval, so the rule is the same
        boundary as ``query_datasource`` and gets the same allowlist.
        """
        resolved: dict[str, str] = {}
        for uid in _rule_datasource_uids(data):
            if uid in _EXPRESSION_DATASOURCE_UIDS:
                continue
            if not self._allowed_datasources:
                raise ScopeViolation(
                    "create_alert_rule: queries against a datasource need "
                    "'allowed_datasources' to be configured; only expressions are allowed"
                )
            if uid not in resolved:
                # Fails closed: an error status raises, a body that isn't a JSON
                # object raises, and a missing name ("") is in no allowlist.
                _validate_uid(uid)
                resp = await client.get(
                    f"{self._base_url}/api/datasources/uid/{quote(uid, safe='')}",
                    headers=self._headers(),
                )
                resp.raise_for_status()
                resolved[uid] = str(resp.json().get("name", ""))
            if resolved[uid] not in self._allowed_datasources:
                raise ScopeViolation(
                    f"create_alert_rule: datasource uid '{uid}' is not in the agent's "
                    "allowed_datasources"
                )

    @tool(mode="write")
    async def create_alert_rule(self, name: str, condition: dict[str, Any]) -> dict[str, Any]:
        """Create an alert rule in the agent's folder.

        Every query in ``condition["data"]`` must name a datasource in the module's
        ``allowed_datasources`` (or a server-side expression, ``__expr__``); with no
        allowlist configured, only expression queries are accepted.

        Args:
            name: Alert rule name.
            condition: Grafana alert condition dict (grafanaConditions format).

        Returns:
            Created alert rule metadata.
        """
        data = condition.get("data", [])
        async with httpx.AsyncClient(timeout=15.0) as client:
            await self._check_rule_datasources(client, data)
            folder_uid = await self._ensure_folder(client)
            payload = {
                "title": name,
                "condition": "C",
                "data": data,
                "folderUID": folder_uid,
                "ruleGroup": f"agent-{self.agent_ctx.agent_id}",
                "noDataState": "NoData",
                "execErrState": "Error",
                "for": condition.get("for", "5m"),
            }
            resp = await client.post(
                f"{self._base_url}/api/v1/provisioning/alert-rules",
                json=payload,
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

"""Manifest loading and validation.

Manifests are YAML (or JSON) files that declare which modules to load,
their mode (read/write), per-module config, and credential source.

The manifest is the source of truth — if a module isn't listed here,
the registry will not load it, even if it exists in the modules directory.
"""

from __future__ import annotations

import os
import re
from datetime import date
from pathlib import Path
from typing import Any, Literal

import structlog
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .exceptions import ManifestError
from .module_selfheal import (
    DEFAULT_DEPENDENCY_INTERVAL_SECONDS,
    DEFAULT_DEPENDENCY_TIMEOUT_SECONDS,
)

_log = structlog.get_logger("ops")

# Pattern for valid agent_type values.
_AGENT_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")

# Rate limit spec format: "<N>/<unit>" e.g. "100/minute", "50/hour", "10/second".
# [0-9], not \d: on str patterns \d matches every Unicode digit.
_RATE_LIMIT_RE = re.compile(r"^[0-9]+/(second|minute|hour)$")

# Default cap on one binary content block forwarded by mcp_proxy (vikunja#1071): 10 MiB,
# about 250x the largest grafana-mcp panel render measured on forge (41 KB).
DEFAULT_MAX_BINARY_BYTES = 10 * 1024 * 1024

# Matches ${VAR_NAME} substitution markers. Only braced form supported — $VAR without
# braces is intentionally not expanded to reduce accidental substitution.
_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env_vars(text: str) -> str:
    """Expand ${VAR_NAME} placeholders in *text* from the process environment.

    Raises ManifestError naming any undefined variable — the agent must not start
    with incomplete config. Expanded values are returned but never logged.

    Warning: manifest fields that receive substitution should be YAML-quoted to
    prevent special characters in the expanded value from corrupting the YAML
    structure. For example::

        url: "${DRAGONFLY_URL}"   # safe — value is a YAML string
        url: ${DRAGONFLY_URL}     # unsafe if value contains ':', '{', '}', or newline
    """
    missing: list[str] = []

    def _replace(m: re.Match) -> str:
        name = m.group(1)
        val = os.environ.get(name)
        if val is None:
            missing.append(name)
            return m.group(0)
        return val

    result = _ENV_VAR_RE.sub(_replace, text)
    if missing:
        raise ManifestError(
            f"Manifest references undefined environment variable(s): {', '.join(missing)}"
        )
    return result


def manifest_env_var_names(path: str) -> set[str]:
    """Return the ``${VAR}`` names a manifest file references, without expanding them.

    audit.py uses these to redact by value: whatever a referenced variable resolved to
    is a value the manifest put into this process's config, so it must not reach a log
    verbatim. Names only; the values are read from the environment by the caller.
    """
    return set(_ENV_VAR_RE.findall(Path(path).read_text()))


# Module config fields that are actually required (cause an error at module __init__ if absent).
# Keys in this dict must match the actual validation in each module's __init__.
_MODULE_REQUIRED_KEYS: dict[str, list[str]] = {
    "filesystem": ["base_path"],
    "sqlite": ["db_dir"],
    "http_proxy": ["allowed_services"],
    "smtp": ["from_address", "allowed_recipients"],
    "matrix": ["allowed_rooms"],
    # mcp_proxy requires url OR command — validated separately in _validate_module_configs
}


class VaultConfig(BaseModel):
    """HashiCorp Vault auth and path config (used when credentials.source == 'vault')."""

    model_config = ConfigDict(extra="forbid")

    addr: str
    auth: Literal["approle"] = "approle"
    role_id_env: str = "VAULT_ROLE_ID"
    secret_id_env: str = "VAULT_SECRET_ID"
    path: str
    kv_version: int = 2


class CredentialSourceConfig(BaseModel):
    """Specifies where to read credentials from."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["env", "file", "vault"] = "env"
    # Required when source == "file"
    path: str | None = None
    # Required when source == "vault"
    vault: VaultConfig | None = None
    # Enforce mode 0600 + matching owner on the secrets file. Set to False
    # to downgrade the check to a warning (operator opt-out, audit M6).
    strict_permissions: bool = True

    @model_validator(mode="after")
    def _check_source_requirements(self) -> CredentialSourceConfig:
        if self.source == "file" and not self.path:
            raise ValueError("credentials.path is required when source is 'file'")
        if self.source == "vault" and not self.vault:
            raise ValueError(
                "credentials.vault (addr, auth, path) is required when source is 'vault'"
            )
        return self


class StateBackendConfig(BaseModel):
    """Config for the shared state backend (rate limiting, HITL)."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["in_process", "dragonfly"] = "in_process"
    # Required when type == "dragonfly"
    url: str | None = None

    @model_validator(mode="after")
    def _check_dragonfly_url(self) -> StateBackendConfig:
        if self.type == "dragonfly" and not self.url:
            raise ValueError("state_backend.url is required when type is 'dragonfly'")
        return self


class RateLimitsConfig(BaseModel):
    """Rate limit declarations from the manifest."""

    model_config = ConfigDict(extra="forbid")

    # Catch-all global limit across all tools for this agent
    global_limit: str | None = None
    # Per-tool limits (supports glob patterns like "mcp_proxy_*")
    per_tool: dict[str, str] = {}

    @model_validator(mode="before")
    @classmethod
    def _extract_global(cls, data: Any) -> Any:
        # "global" is a Python keyword; map it to global_limit
        if isinstance(data, dict) and "global" in data:
            if "global_limit" in data:
                # Two names for one field: one would silently replace the other.
                raise ValueError("rate_limits sets both 'global' and 'global_limit'; use 'global'")
            data = dict(data)
            data["global_limit"] = data.pop("global")
        return data

    @field_validator("global_limit", mode="before")
    @classmethod
    def _validate_global(cls, v: Any) -> Any:
        if v is not None and not _RATE_LIMIT_RE.fullmatch(str(v)):
            raise ValueError(f"rate_limits.global must be '<N>/second|minute|hour', got {v!r}")
        return v

    @field_validator("per_tool", mode="before")
    @classmethod
    def _validate_per_tool(cls, v: Any) -> Any:
        if not isinstance(v, dict):
            return v
        for key, val in v.items():
            if not _RATE_LIMIT_RE.fullmatch(str(val)):
                raise ValueError(
                    f"rate_limits.per_tool[{key!r}] must be '<N>/second|minute|hour', got {val!r}"
                )
        return v


_NTFY_TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# Matrix room id (!localpart:server) or alias (#alias:server).
_MATRIX_ROOM_RE = re.compile(r"^[!#][A-Za-z0-9._=/+-]+:[A-Za-z0-9.-]+$")


class NotifyConfig(BaseModel):
    """Notification channel for HITL approval requests."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["ntfy", "matrix", "webhook", "log"] = "log"
    # ntfy: server url + topic (server may default to https://ntfy.sh)
    url: str | None = None
    topic: str | None = None
    # matrix: room id (homeserver + access token come from credentials)
    room: str | None = None

    @field_validator("topic")
    @classmethod
    def _validate_topic(cls, v: str | None) -> str | None:
        if v is not None and not _NTFY_TOPIC_RE.fullmatch(v):
            raise ValueError(f"hitl.notify.topic must match ^[A-Za-z0-9_-]{{1,64}}$, got {v!r}")
        return v

    @field_validator("room")
    @classmethod
    def _validate_room(cls, v: str | None) -> str | None:
        if v is not None and not _MATRIX_ROOM_RE.fullmatch(v):
            raise ValueError(
                f"hitl.notify.room must be a Matrix room id (!… or #…) "
                f"of the form '!local:server' or '#alias:server', got {v!r}"
            )
        return v

    @field_validator("url")
    @classmethod
    def _validate_url(cls, v: str | None) -> str | None:
        if v is not None and not (v.startswith("http://") or v.startswith("https://")):
            raise ValueError(f"hitl.notify.url must start with 'http://' or 'https://', got {v!r}")
        return v

    @model_validator(mode="after")
    def _check_required_fields(self) -> NotifyConfig:
        if self.type == "ntfy" and not self.topic:
            raise ValueError("hitl.notify.topic is required when type is 'ntfy'")
        if self.type == "webhook" and not self.url:
            raise ValueError("hitl.notify.url is required when type is 'webhook'")
        if self.type == "matrix" and not self.room:
            raise ValueError("hitl.notify.room is required when type is 'matrix'")
        return self


class HitlSigningConfig(BaseModel):
    """Signed approval statements (see ``hitl_signing``).

    off     — (default) today's behaviour: a pre-approval token is accepted if it
              exists. Kept as the default so existing deployments do not break.
    observe — every token is verified and the result logged
              (``hitl_signature_ok`` / ``hitl_signature_rejected``), but an
              unsigned or invalid token is still accepted. For rollout only:
              it proves the signer works before anything depends on it.
    enforce — only a token carrying a valid statement signed by the key at
              ``public_key_path`` approves a call. Anything else is treated as
              no approval, and the call is rejected as a new request.
    """

    model_config = ConfigDict(extra="forbid")

    mode: Literal["off", "observe", "enforce"] = "off"
    public_key_path: str | None = None
    # What the agent is told to ask the operator to run, followed by the approval
    # id, in the rejection message in every mode except off. Deployment-specific (it usually
    # names a sudo target), so it is configuration, not code.
    approve_command: str = "scoped-mcp-approve"

    @model_validator(mode="after")
    def _key_required(self) -> HitlSigningConfig:
        if self.mode != "off" and not self.public_key_path:
            raise ValueError(f"hitl.signing.public_key_path is required when mode is {self.mode!r}")
        return self


class HitlConfig(BaseModel):
    """Human-in-the-loop approval config (v1.0)."""

    model_config = ConfigDict(extra="forbid")

    # Resolution mode for gated calls (SMCP — hitl interactive mode).
    #   enforce     — (default) reject-then-wait via Matrix + the bot-mediated
    #                 approve endpoint / operator CLI. Resolution comes from an
    #                 out-of-band channel the requesting agent cannot write to.
    #                 This is the real mechanism for headless / clone-pool agents.
    #   interactive — same Matrix notify + same immediate reject (the agent still
    #                 stops and asks), but resolved in-session by the agent itself
    #                 via the ``scoped_mcp_hitl_confirm`` tool, which is registered
    #                 ONLY for interactive-mode agents. It trusts the agent's own
    #                 report that the operator approved in the current conversation
    #                 turn — the same trust level every other interactive tool call
    #                 already runs under. Never use for unattended runs.
    mode: Literal["enforce", "interactive"] = "enforce"
    # Glob patterns for tools that require explicit operator approval before execution
    approval_required: list[str] = []
    # Glob patterns for tools that should be logged-only (synthetic empty-success response,
    # never forwarded). Useful for observing what an agent would do before enabling a tool.
    shadow: list[str] = []
    # Auto-reject after this many seconds with no decision
    timeout_seconds: int = 300
    notify: NotifyConfig = NotifyConfig()
    signing: HitlSigningConfig = HitlSigningConfig()

    @field_validator("timeout_seconds")
    @classmethod
    def _timeout_positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError(f"hitl.timeout_seconds must be positive, got {v}")
        return v

    @model_validator(mode="after")
    def _no_self_approval_under_signing(self) -> HitlConfig:
        # interactive mode registers scoped_mcp_hitl_confirm, which approves on the
        # requesting agent's own word. Under signing enforce that is a self-approval
        # route beside the one signing exists to close, so the combination is refused
        # at startup rather than quietly re-opening it.
        if self.signing.mode == "enforce" and self.mode == "interactive":
            raise ValueError(
                "hitl.mode 'interactive' cannot be combined with hitl.signing.mode 'enforce': "
                "scoped_mcp_hitl_confirm would let the agent approve its own call"
            )
        return self


class AuditConfig(BaseModel):
    """Audit event emission and logging configuration."""

    model_config = ConfigDict(extra="forbid")

    # Agent-bus: write tool.called events directly to the JSONL log
    agent_bus_emit: bool = False
    agent_bus_comms_dir: str | None = None
    # Agent-bus: write hitl.requested/approved/refused/closed to
    # <agent_bus_comms_dir>/outbox/scoped-mcp/, and run the HITL reconcile that detects
    # expiries and approver denies. Never carries a tool-argument value. Separate from
    # agent_bus_emit because that one is a session-scoped, per-call stream.
    agent_bus_hitl_emit: bool = False

    # Argument logging: include kwargs in local JSONL (default: on)
    # Disable when the audit log is shipped off-host or stored with lower access control.
    log_args: bool = True

    # OTel service name used in span resource attributes.
    # The OTLP endpoint is still configured via OTEL_EXPORTER_OTLP_ENDPOINT env var.
    otel_service_name: str = "scoped-mcp"

    @model_validator(mode="after")
    def _check_agent_bus_requirements(self) -> AuditConfig:
        if self.agent_bus_emit and not self.agent_bus_comms_dir:
            raise ValueError("audit.agent_bus_comms_dir is required when agent_bus_emit is true")
        if self.agent_bus_hitl_emit and not self.agent_bus_comms_dir:
            raise ValueError(
                "audit.agent_bus_comms_dir is required when agent_bus_hitl_emit is true"
            )
        return self


class SessionConfig(BaseModel):
    """Session attribution configuration (see ``session.py``)."""

    model_config = ConfigDict(extra="forbid")

    # Directory holding task-dispatcher's launch records (<agent>-<task8>.json). A
    # forwarded run id is attributed only when the record there binds it to this
    # broker's agent type. None means forge's default, ~/.claude/comms/artifacts/task-launches.
    launch_records_dir: str | None = None

    @field_validator("launch_records_dir")
    @classmethod
    def _absolute_dir(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not v or "\x00" in v or not os.path.isabs(os.path.expanduser(v)):
            raise ValueError(
                "session.launch_records_dir must be an absolute path (or start with ~)"
            )
        return v


class ArgumentFilterRule(BaseModel):
    """A single argument-content filter rule from the manifest."""

    model_config = ConfigDict(extra="forbid")

    name: str
    pattern: str
    fields: list[str] = ["*"]
    action: Literal["block", "warn"] = "block"
    decode: list[Literal["base64", "urlsafe_base64", "url"]] = []
    case_insensitive: bool = False

    @field_validator("fields")
    @classmethod
    def _fields_nonempty(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("argument_filters[*].fields must not be empty")
        return v

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as e:
            raise ValueError(f"argument_filters[*].pattern is not a valid regex: {e}") from e
        return v


class ResponseFilterRule(BaseModel):
    """A single response-content filter rule from the manifest."""

    model_config = ConfigDict(extra="forbid")

    name: str
    pattern: str
    action: Literal["block", "warn", "redact"] = "warn"
    decode: list[Literal["base64", "urlsafe_base64", "url"]] = []
    case_insensitive: bool = False

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as e:
            raise ValueError(f"response_filters[*].pattern is not a valid regex: {e}") from e
        return v


#: The grant-lint rules a module-level ``deviation`` may exempt. The rules themselves live
#: in the operator's grant linter (``grant-lint.py``), not in scoped-mcp; this list must
#: name the same ones, so a typo is refused at load rather than exempting nothing.
GRANT_LINT_RULES = ("allowlist_required", "hitl_required", "consistent_mode")

# Unicode control characters (Cc) and line/paragraph separators. A deviation is shown to
# the agent in scoped_mcp_status, so it stays one line of plain text.
_DEVIATION_FORBIDDEN_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

#: Output caps for the deviation text in scoped_mcp_status. They match the load-time
#: limits, so they only bite if a value reached the model some other way.
DEVIATION_REASON_MAX = 500
DEVIATION_DECIDED_BY_MAX = 64
DEVIATION_TICKET_MAX = 64


class ModuleDeviation(BaseModel):
    """A recorded, reviewed exception to a grant-lint rule for one module.

    Metadata only: scoped-mcp enforces nothing from it, and no call is allowed or refused
    because of it. grant-lint.py skips exactly the rules named in ``rules`` for this module
    and prints the exemption with its reason and ticket. ``scoped_mcp_status`` shows it to
    the agent. Anyone who can edit a manifest can add one, so review of the manifest change
    is the control (README, "Deviation marker").
    """

    model_config = ConfigDict(extra="forbid")

    rules: list[Literal["allowlist_required", "hitl_required", "consistent_mode"]] = Field(
        min_length=1
    )
    reason: str = Field(min_length=1, max_length=DEVIATION_REASON_MAX)
    decided_by: str = Field(min_length=1, max_length=DEVIATION_DECIDED_BY_MAX)
    decided: date
    # Any tracker's reference ("PROJ-12", "#520", a URL): scoped-mcp does not
    # interpret it, only shows it.
    ticket: str = Field(min_length=1, max_length=DEVIATION_TICKET_MAX)

    @field_validator("rules")
    @classmethod
    def _rules_unique(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v):
            raise ValueError("deviation.rules lists a rule more than once")
        return v

    @field_validator("reason", "decided_by", "ticket")
    @classmethod
    def _one_line_of_text(cls, v: str, info: Any) -> str:
        if not v.strip():
            raise ValueError(f"deviation.{info.field_name} is blank")
        if _DEVIATION_FORBIDDEN_RE.search(v):
            raise ValueError(
                f"deviation.{info.field_name} contains a control or line-break character"
            )
        return v

    def for_status(self) -> dict[str, Any]:
        """The marker as scoped_mcp_status shows it, every text field capped."""
        return {
            "rules": list(self.rules),
            "reason": self.reason[:DEVIATION_REASON_MAX],
            "decided_by": self.decided_by[:DEVIATION_DECIDED_BY_MAX],
            "decided": self.decided.isoformat(),
            "ticket": self.ticket[:DEVIATION_TICKET_MAX],
        }


class ModuleConfig(BaseModel):
    """Per-module configuration from the manifest."""

    model_config = ConfigDict(extra="forbid")

    # A reviewed exception to a grant-lint rule (v1.21.0).
    # Shown in scoped_mcp_status; enforces nothing. See ModuleDeviation.
    deviation: ModuleDeviation | None = None

    # None means "all tools" (used for write-only notification modules)
    mode: Literal["read", "write"] | None = None
    # Optional: override the class looked up by manifest key.
    # Use when multiple instances of the same module class are needed.
    # Example: type: mcp_proxy with key: task-queue and key: agent-bus
    type: str | None = None
    config: dict[str, Any] = {}
    # SMCP-31: an intentionally-offline-capable dependency (e.g. claudebox-ops
    # pointing at a host that is sometimes powered off on purpose). A
    # failed_import/failed_init/failed_startup on an optional module does not
    # count toward failed_count/healthy — it is tracked separately under
    # offline_optional_modules so it stays visible without flipping the whole
    # process to degraded/503.
    optional: bool = False
    # Dependency-ready gate. When this module's config carries a loopback http
    # URL, wait up to ``dependency_wait_timeout_seconds`` (polling every
    # ``dependency_wait_interval_seconds``) for that port to accept a connection
    # before instantiating the module — killing the PM2 start-ordering race
    # against a co-located dependency. Loopback only; a remote dependency never
    # gates startup. On expiry the module falls through to its normal
    # failed_init path and the background re-init loop takes over, so startup
    # stays bounded regardless of the value set here. 0 disables the gate.
    dependency_wait_timeout_seconds: float = Field(default=DEFAULT_DEPENDENCY_TIMEOUT_SECONDS, ge=0)
    dependency_wait_interval_seconds: float = Field(
        default=DEFAULT_DEPENDENCY_INTERVAL_SECONDS, gt=0
    )

    @field_validator("mode", mode="before")
    @classmethod
    def _normalise_mode(cls, v: Any) -> Any:
        if v == "":
            return None
        return v


class ContentLimitsConfig(BaseModel):
    """Size limits on content scoped-mcp forwards from an upstream (vikunja#1071)."""

    model_config = ConfigDict(extra="forbid")

    # Largest decoded size, in bytes, of one image/audio block or embedded blob that
    # mcp_proxy forwards. A bigger block is replaced by a text stub naming its type and
    # size. 0 disables the cap. An mcp_proxy module can override it with
    # ``config.max_binary_bytes``.
    max_binary_bytes: int = Field(default=DEFAULT_MAX_BINARY_BYTES, ge=0, strict=True)


class InteractionPermissions(BaseModel):
    """Agent interaction permission lists — consumed by the task dispatcher, not scoped-mcp."""

    model_config = ConfigDict(extra="forbid")

    auto_approved: list[str] = []
    needs_approval: list[str] = []


class WorkspaceAccessEntry(BaseModel):
    """A filesystem path an agent may access — platform metadata, not consumed by scoped-mcp.

    Modeled explicitly (rather than tolerated via extra="ignore") so the top-level Manifest
    can keep extra="forbid" — preserving shadowing-attack protection against unknown fields
    while still validating the workspace_access blocks present in every agent manifest.
    """

    model_config = ConfigDict(extra="forbid")

    path: str
    access: Literal["readonly", "readwrite"]
    git_backed: bool = False
    branch_required: bool = False


class Manifest(BaseModel):
    """Top-level manifest model."""

    model_config = ConfigDict(extra="forbid")

    agent_type: str
    description: str = ""
    # Platform metadata — read by task dispatcher and agent bus, ignored by scoped-mcp.
    max_auto_risk: str | None = None
    interaction_permissions: InteractionPermissions | None = None
    # Platform metadata — filesystem access map read by other agents, not by scoped-mcp.
    workspace_access: list[WorkspaceAccessEntry] | None = None
    modules: dict[str, ModuleConfig]
    credentials: CredentialSourceConfig = CredentialSourceConfig()
    state_backend: StateBackendConfig = StateBackendConfig()
    rate_limits: RateLimitsConfig | None = None
    argument_filters: list[ArgumentFilterRule] | None = None
    response_filters: list[ResponseFilterRule] | None = None
    hitl: HitlConfig | None = None
    audit: AuditConfig | None = None
    session: SessionConfig = SessionConfig()
    content_limits: ContentLimitsConfig = ContentLimitsConfig()

    @field_validator("agent_type")
    @classmethod
    def _agent_type_pattern(cls, v: str) -> str:
        if not _AGENT_TYPE_RE.fullmatch(v):
            raise ValueError(f"agent_type must match ^[a-z0-9][a-z0-9_-]{{0,62}}$, got {v!r}")
        return v

    @field_validator("modules")
    @classmethod
    def _modules_nonempty(cls, v: dict) -> dict:
        if not v:
            raise ValueError("manifest must declare at least one module")
        return v

    @model_validator(mode="after")
    def _validate_hitl_requires_dragonfly(self) -> Manifest:
        # HITL relies on cross-process pub/sub for the operator CLI to approve a
        # call held in the server process — the in-process backend cannot bridge
        # processes. Fail at manifest load, not at first approval attempt.
        if (
            self.hitl is not None
            and (self.hitl.approval_required or self.hitl.shadow)
            and self.state_backend.type != "dragonfly"
        ):
            raise ValueError(
                "hitl requires state_backend.type: dragonfly — the in-process backend "
                "cannot share approval state with the operator CLI. Configure "
                "state_backend.type: dragonfly with a url, then re-load."
            )
        return self

    @model_validator(mode="after")
    def _validate_module_configs(self) -> Manifest:
        errors: list[str] = []
        for key, mod_cfg in self.modules.items():
            # Resolve the actual module name (type: field overrides the key)
            module_name = mod_cfg.type or key
            required = _MODULE_REQUIRED_KEYS.get(module_name, [])
            for field in required:
                if not mod_cfg.config.get(field):
                    errors.append(
                        f"modules.{key}: missing required config field '{field}'"
                        f" (required for '{module_name}' module)"
                    )
            # mcp_proxy requires url OR command (not both, not neither)
            has_connection = mod_cfg.config.get("url") or mod_cfg.config.get("command")
            if module_name == "mcp_proxy" and not has_connection:
                errors.append(
                    f"modules.{key}: mcp_proxy requires either 'url' (HTTP) or"
                    " 'command' (stdio) in config"
                )
            # Checked here as well as in McpProxyModule.__init__ so that `scoped-mcp
            # validate` rejects a bad override before a deploy restarts anything.
            if module_name == "mcp_proxy" and "max_binary_bytes" in mod_cfg.config:
                cap = mod_cfg.config["max_binary_bytes"]
                if isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
                    errors.append(
                        f"modules.{key}: max_binary_bytes must be an integer >= 0"
                        " (0 disables the cap)"
                    )
            # forward_identity / result_attributes: the same checks McpProxyModule runs at
            # init, so `scoped-mcp validate` refuses them first.
            # Unknown keys only warn, at module init: refusing them would stop brokers
            # whose manifests carry keys older releases tolerated.
            if module_name == "mcp_proxy":
                from .modules.mcp_proxy_config import validate_proxy_config

                errors.extend(f"modules.{key}: {p}" for p in validate_proxy_config(mod_cfg.config))
            # mode: read has no effect on mcp_proxy — capability restriction for proxied
            # tools requires tool_denylist, not mode filtering
            if module_name == "mcp_proxy" and mod_cfg.mode == "read":
                _log.warning(
                    "mcp_proxy_mode_read_noop",
                    module=key,
                    hint=(
                        "mode:read has no effect on mcp_proxy modules"
                        " — use tool_denylist to restrict tools"
                    ),
                )
        if errors:
            raise ValueError("\n".join(errors))
        return self


# A key shown in a duplicate-key error: a plain name. Anything else could be an expanded
# ${VAR} value, and ManifestError text never carries one.
_SHOWABLE_KEY_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


class _DuplicateKeyError(yaml.YAMLError):
    """A mapping repeats a key. Carries the key and both 1-based line numbers."""

    def __init__(self, key: Any, first_line: int, second_line: int) -> None:
        super().__init__("duplicate mapping key")
        self.key = key
        self.first_line = first_line
        self.second_line = second_line


class _StrictSafeLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` that refuses a repeated key in any mapping, at any depth.

    PyYAML keeps the last of two equal keys. A second ``hitl:`` block, or a repeated
    module key, would then silently replace the one a reviewer read, and pydantic's
    ``extra="forbid"`` never sees the first. ``<<`` merge keys are not counted: an
    explicit key overriding a merged one is what a merge is for. A mapping given inline
    as a merge value (``<<: {...}``, or a list of them) is checked too: PyYAML flattens
    it into the parent without constructing it on its own.

    Each mapping node is checked once per load, before PyYAML first flattens it. A
    flattened node holds a merged key and its override side by side with no merge tag
    left, so checking it again (an anchor merged a second time) would refuse a valid file.
    """

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._checked: set[int] = set()

    def _refuse_duplicates(self, node: yaml.MappingNode) -> None:
        # Also stops an alias that makes a merge value refer back to a mapping being checked.
        if id(node) in self._checked:
            return
        self._checked.add(id(node))
        seen: dict[Any, int] = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                merged = (
                    value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
                )
                for sub in merged:
                    if isinstance(sub, yaml.MappingNode):
                        self._refuse_duplicates(sub)
                continue
            key = self.construct_object(key_node, deep=True)
            try:
                first = seen.get(key)
            except TypeError:
                continue  # unhashable: the base constructor refuses it
            line = key_node.start_mark.line + 1
            if first is not None:
                raise _DuplicateKeyError(key, first, line)
            seen[key] = line

    def construct_mapping(self, node: yaml.Node, deep: bool = False) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            self._refuse_duplicates(node)
        return super().construct_mapping(node, deep=deep)


def load_manifest(path: str) -> Manifest:
    """Load and validate a manifest file (YAML or JSON).

    Raises ManifestError on file-not-found, parse errors, or validation failures.
    """
    manifest_path = Path(path)
    if not manifest_path.exists():
        raise ManifestError(f"Manifest file not found: {path}")

    try:
        source = manifest_path.read_text()
        text = _expand_env_vars(source)
        # A SafeLoader subclass: safe_load's constructors, plus the duplicate-key check.
        raw = yaml.load(text, Loader=_StrictSafeLoader)
    except _DuplicateKeyError as e:
        key = e.key
        # The key must also share no text with a substituted value: a key that is (or is
        # part of) an expanded ${VAR} can be in the source by coincidence, inside the
        # placeholder's own name.
        substituted = [v for n in _ENV_VAR_RE.findall(source) if (v := os.environ.get(n))]
        shown = (
            repr(key)
            if isinstance(key, str)
            and _SHOWABLE_KEY_RE.fullmatch(key)
            and key in source
            and not any(key in v or v in key for v in substituted)
            else "<key not shown>"
        )
        raise ManifestError(
            f"Manifest '{path}' repeats key {shown} at lines {e.first_line} and "
            f"{e.second_line}; a later key would silently replace the earlier one"
        ) from None
    except yaml.YAMLError as e:
        # Do not include str(e) — PyYAML error messages may contain the expanded
        # manifest text, which can include secret values from env var substitution.
        raise ManifestError(f"Failed to parse manifest '{path}': YAML syntax error") from e

    if not isinstance(raw, dict):
        raise ManifestError(f"Manifest '{path}' must be a YAML/JSON object at the top level")

    try:
        return Manifest.model_validate(raw)
    except Exception as e:
        # Do not include str(e) — Pydantic ValidationError messages include field
        # values, which can contain secret values from env var substitution.
        raise ManifestError(f"Manifest '{path}' failed validation: {type(e).__name__}") from e

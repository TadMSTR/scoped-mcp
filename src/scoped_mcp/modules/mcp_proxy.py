"""MCP server proxy module — forward tool calls to any upstream MCP server.

Supports HTTP (streamable-http) and stdio transports. Tools are discovered
at startup via MCP tools/list and registered dynamically. The manifest key
becomes the tool name prefix; tool_allowlist/tool_denylist filter which
upstream tools are exposed.

HTTP transport: a new connection is opened per tool call (cheap, stateless).

stdio transport: two subprocess spawns occur per module lifetime:
  1. A short-lived subprocess during __init__ for tool discovery (tools/list).
  2. A persistent subprocess opened in startup() and reused for all tool calls.
The persistent subprocess is closed in shutdown() when the server stops.

Security note: unlike http_proxy, this module does NOT block loopback or
RFC1918 addresses. mcp_proxy is explicitly for proxying local services
declared by the operator in the manifest. The URL is operator-controlled,
not user-supplied. See docs/threat-model.md for the distinction.

Config:
    url (str): URL of an HTTP streamable-http MCP server.
        XOR
    command (str): Executable path for a stdio MCP server.
    args (list[str]): Arguments to pass to the command.

    env (dict[str, str]): Optional environment variables for a spawned stdio
        child. Only applies to stdio (command) transport — has no effect on HTTP
        transport, which spawns nothing.

        **A stdio child does not inherit scoped-mcp's environment**, however many
        credentials the broker process itself holds. Anything the child needs must
        be named here explicitly.

        What it gets instead is a minimal safe base, and the mechanism matters more
        than any snapshot of it: the MCP SDK forwards a fixed ALLOWLIST of names
        (`mcp.client.stdio.DEFAULT_INHERITED_ENV_VARS` — currently HOME, LOGNAME,
        PATH, SHELL, TERM, USER on POSIX), and forwards each one **only if it is set
        in the parent**. So the base is a subset of that list, not the list itself:
        measured on this host, a child saw HOME, LOGNAME, PATH, SHELL with TERM and
        USER unset in the parent, and all six with them set. Python adds LC_CTYPE on
        top, which is not part of the SDK allowlist at all.

        Do not treat any of those names as guaranteed present. The allowlist is
        SDK-version and platform dependent, and membership of it is necessary but
        not sufficient — read the constant if you need the current answer.

        `env` EXTENDS that safe base rather than replacing it: a module declaring
        one variable still gets PATH. It does not widen to the rest of the broker
        environment — only the keys named here are added. That is the intended
        exposure model (vikunja#436 explicitly rejected blanket passthrough), and
        it is asserted against a real spawned child in
        tests/test_modules/test_mcp_proxy.py rather than against the transport
        spec, since neither property is observable from the spec alone.

        Note what this means for diagnosis: a child silently missing a credential
        looks identical to the upstream feature being disabled. If a proxied
        stdio server reports a capability as "not configured", check for an `env`
        block in the manifest before concluding the upstream is at fault — that
        misreading is what vikunja#436 recorded.

    headers (dict[str, str]): Optional HTTP headers to send with every request
        to the upstream MCP server. Only applies to HTTP (url) transport — has
        no effect on stdio transport. Sensitive header values (e.g. Authorization)
        are automatically redacted by the structlog sanitize processor.

    ${VAR_NAME} substitution applies to `headers` values and to `env` values, and
        in fact to every field of the manifest: manifest.py expands the whole file
        as text before it is parsed as YAML (`_expand_env_vars`, called from
        `load_manifest`), reading from the environment of the scoped-mcp process.
        It is not a per-field feature of this module and there is no field it
        skips. Two consequences worth knowing:
          - Only the braced form is expanded. A bare $VAR is left alone.
          - An undefined variable is a hard startup failure for the whole agent,
            not a silent empty string — the manifest names it and load fails.
        Expanded values are never logged. `env` values are never logged either:
        the one place `env` is mentioned in a log record is the ignored-on-HTTP
        warning below, which emits sorted key names only — the same
        keys-not-values discipline _validate_arguments uses for arguments.

    forward_identity (bool): HTTP only, default false. When true, every proxied call
        also sends X-Forge-Run-Id and X-Forge-Task-Id (only when the launch record binds
        them; see session.call_identity) and X-Forge-Session-Id (this broker's
        per-client session id), so the upstream can attribute the call to a dispatcher
        run and task. Attribution, not authorization: see docs/threat-model.md. Static
        ``headers`` may not name these three while it is on. Ignored, with a warning, on
        stdio.

    result_attributes (list[dict]): Optional ``{tool, path, transform, name}`` entries
        (at most 8). After a successful call of ``tool`` — the namespaced name agents
        call, e.g. ``qmd_query``, or the upstream name — the values at ``path``
        (``results[].file``) are transformed (``first_path_segment``) and counted onto
        the audit record as ``result_attrs`` and the span as ``scoped_mcp.result.<name>``.
        Counts of short plain values only: a value matching the pattern is recorded
        verbatim as a key, so ``path`` must select non-sensitive fields. Nothing outside
        ``path`` is recorded, and the result is never changed. See mcp_proxy_config.py.

    Any other key is ignored and logged once at startup as
    ``mcp_proxy_unknown_config_key`` (key name only).

    tool_allowlist (list[str]): If set, only these tools are exposed.
        Empty list or absent = all tools exposed.
    tool_denylist (list[str]): Tools in this list are never exposed.
        Applied after allowlist filtering.
    discovery_timeout_seconds (float): Timeout for the initial tools/list
        call at startup. Default: 10.0.
    call_timeout (float): Seconds one proxied call may take, the stdio reconnect and
        retry included. Over it the agent gets a scoped-mcp tool error
        (``UpstreamTimeout``) and a stdio module drops its persistent client, so the
        next call reconnects instead of waiting behind the unanswered reply. Default:
        unset, no limit.
    max_binary_bytes (int): Override the manifest-wide
        ``content_limits.max_binary_bytes`` for this module. An image or audio
        block, or an embedded blob, whose decoded size is over the cap is replaced
        by a text stub naming its type, MIME type and size; the other blocks are
        kept. 0 disables the cap. Default: the manifest value (10 MiB).

    ``tool_allowlist``, ``tool_denylist`` and ``args`` must be lists of strings and
    ``env`` a mapping of strings; any other shape is refused at load.

    A tool whose inputSchema needs a ``$ref`` that only a fetch could resolve is not
    registered (``mcp_proxy_tool_refused``). No ``$ref`` is ever retrieved.

Note: the manifest mode: field has no effect for mcp_proxy — use
tool_allowlist/tool_denylist for access control instead.

Required credentials: none (upstream credentials stay in the upstream service)
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import functools
import inspect
import keyword
import operator
import re
from datetime import UTC, datetime
from typing import Any, ClassVar

import anyio
import jsonschema
import referencing
import referencing.exceptions
import referencing.jsonschema
import structlog
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from mcp.shared.exceptions import McpError
from mcp.types import (
    AudioContent,
    BlobResourceContents,
    EmbeddedResource,
    ImageContent,
    TextContent,
)
from pydantic_core import to_json, to_jsonable_python

from ..exceptions import UpstreamTimeout, UpstreamToolError, UpstreamUnavailable
from ..manifest import DEFAULT_MAX_BINARY_BYTES
from . import mcp_proxy_config as proxy_cfg
from ._base import ToolModule

_log = structlog.get_logger("audit")
_ops_log = structlog.get_logger("ops")

# A MIME type is upstream-controlled and goes into the stub text the agent reads, so
# only a plain type/subtype is quoted back; anything else is reported as "unknown".
_MIME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9.+-]{0,63}")

# Errors that indicate the persistent stdio upstream's transport is dead (subprocess
# exited, pipe closed, connection reset) — as opposed to a legitimate tool-level error
# from a healthy upstream. A single transparent reconnect+retry is attempted for these;
# anything else propagates untouched so real upstream outages are not masked (plan item 4).
_RECONNECTABLE_ERRORS: tuple[type[BaseException], ...] = (
    anyio.BrokenResourceError,
    anyio.ClosedResourceError,
    anyio.EndOfStream,
    ConnectionError,  # includes ConnectionResetError / BrokenPipeError
    ProcessLookupError,
    EOFError,
)


def _is_reconnectable(exc: BaseException) -> bool:
    """True if exc (or, unwrapping an ExceptionGroup, any leaf) is a dead-transport error."""
    if isinstance(exc, _RECONNECTABLE_ERRORS):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return any(_is_reconnectable(e) for e in exc.exceptions)
    return False


def _is_httpx_error(exc: BaseException) -> bool:
    """True for an httpx error; audit's _agent_facing_error gives those URL-free text."""
    try:
        import httpx
    except ImportError:  # pragma: no cover - fastmcp depends on httpx
        return False
    return isinstance(exc, (httpx.HTTPError, httpx.InvalidURL))


def _exception_text(exc: BaseException) -> str:
    """``str(exc)``, or its class name when it has no usable text."""
    try:
        text = str(exc)
    except Exception:
        text = ""
    return text or f"upstream call failed: {type(exc).__name__}"


def _coerce_schema(raw: Any) -> dict[str, Any] | None:
    """Return raw if it is a usable JSON Schema dict, else None.

    fastmcp tool descriptors sometimes carry pydantic models or empty dicts —
    only a non-empty dict is a real schema worth validating against.
    """
    if isinstance(raw, dict) and raw:
        return raw
    return None


def _refuse_retrieval(uri: str) -> referencing.Resource:
    """The registry's ``retrieve``: no ``$ref`` is ever fetched from anywhere."""
    raise LookupError("remote $ref retrieval is disabled")


# Passed to every jsonschema validation of an upstream schema. Without a registry,
# jsonschema falls back to urlopen() on any $ref it cannot resolve locally: synchronous,
# no timeout, any scheme including file://, and repeated on every call, all from the
# broker's own network position (code review bfc6dacb35c568ca). Local refs (#/$defs/...,
# an embedded $id) still resolve; anything else is Unresolvable.
_NO_REMOTE_REFS = referencing.Registry(retrieve=_refuse_retrieval)


def _needs_remote_ref(schema: dict[str, Any]) -> bool:
    """True if a ``$ref`` in ``schema`` could only be satisfied by retrieving a document.

    Walks the schema the way jsonschema does, each subresource under its own base URI,
    and looks every ``$ref`` and ``$dynamicRef`` up in a registry like ``_NO_REMOTE_REFS``
    whose ``retrieve`` records the attempt. A ref that reaches ``retrieve`` (a URL, or a
    relative ref with no local base) is remote. A local pointer to nothing is not:
    validation reports it if the call ever reaches it, as before.
    """
    attempted: list[str] = []

    def _record(uri: str) -> referencing.Resource:
        attempted.append(uri)
        raise LookupError("remote $ref retrieval is disabled")

    try:
        spec, root = _schema_resource(schema)
        # Crawled once, so every embedded $id is registered up front. An uncrawled
        # registry crawls the whole schema again on each lookup that misses, which made
        # this walk quadratic in embedded-$id refs.
        uri = root.id() or ""
        registry = referencing.Registry(retrieve=_record).with_resource(uri, root).crawl()
        _walk_refs(registry.resolver(base_uri=uri), root, spec)
    except Exception:
        # Too odd to walk: fall back to the text of the refs. Too deep for that as well:
        # refuse it, rather than let one tool's schema fail the module's discovery.
        try:
            return bool(attempted) or _has_non_fragment_ref(schema)
        except RecursionError:
            return True
    return bool(attempted)


def _schema_resource(schema: dict[str, Any]) -> tuple[Any, referencing.Resource]:
    """The schema's dialect (its ``$schema``, else 2020-12) and the schema as a resource."""
    spec = referencing.jsonschema.specification_with(
        str(schema.get("$schema", "")), default=referencing.jsonschema.DRAFT202012
    )
    return spec, spec.create_resource(schema)


def _build_validator(schema: dict[str, Any]) -> Any:
    """A validator for ``schema``, built once and reused for every call.

    Raises if the schema is not a valid JSON Schema (``check_schema``), so that is
    found once, at discovery, instead of on every call. The registry is
    ``_NO_REMOTE_REFS`` with this schema crawled into it: per-call validation against an
    uncrawled registry was quadratic in embedded-``$id`` refs, the same as the ref walk.
    """
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    _, root = _schema_resource(schema)
    registry = _NO_REMOTE_REFS.with_resource(root.id() or "", root).crawl()
    return cls(schema, registry=registry)


def _schema_refusal(schema: dict[str, Any]) -> str | None:
    """Why a tool with this ``inputSchema`` is refused at discovery, or None.

    Fixed text only: the schema is upstream-controlled, so none of it is quoted.
    """
    if _needs_remote_ref(schema):
        return "inputSchema $ref cannot be resolved without a fetch"
    try:
        _build_validator(schema)
    except Exception:
        return "inputSchema is not a valid JSON Schema"
    return None


# A path element shown in a validation error: an identifier. Anything else is not echoed.
_SHOWABLE_PATH_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def _describe_path(path: Any) -> str:
    """``'a'[0]'b'`` style location of a failing value, built only from identifiers and
    indexes, or ``the arguments`` for the top level."""
    parts = []
    for p in path:
        if isinstance(p, int):
            parts.append(f"[{p}]")
        elif isinstance(p, str) and _SHOWABLE_PATH_RE.fullmatch(p):
            parts.append(repr(p))
        else:
            parts.append("<key>")
    return "".join(parts) or "the arguments"


def _walk_refs(resolver: Any, resource: referencing.Resource, spec: Any) -> None:
    """Look up every ref in ``resource`` and its subresources; failures are ignored.

    ``spec`` is the dialect in force: the root's, or a subschema's own ``$schema``.
    """
    contents = resource.contents
    if isinstance(contents, dict):
        if isinstance(contents.get("$schema"), str):
            spec = referencing.jsonschema.specification_with(contents["$schema"], default=spec)
        # $dynamicRef is a keyword only in 2020-12. In an older dialect it is an unknown
        # key the validator ignores, so it must not get the tool refused.
        keys = ("$ref", "$dynamicRef")
        if spec is not referencing.jsonschema.DRAFT202012:
            keys = ("$ref",)
        for key in keys:
            ref = contents.get(key)
            if isinstance(ref, str):
                with contextlib.suppress(referencing.exceptions.Unresolvable):
                    resolver.lookup(ref)
    for sub in resource.subresources():
        _walk_refs(resolver.in_subresource(sub), sub, spec)


def _has_non_fragment_ref(node: Any) -> bool:
    """True if any ``$ref``/``$dynamicRef`` string anywhere in ``node`` is not ``#...``."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("$ref", "$dynamicRef") and isinstance(value, str):
                if not value.startswith("#"):
                    return True
            elif _has_non_fragment_ref(value):
                return True
    elif isinstance(node, list):
        return any(_has_non_fragment_ref(v) for v in node)
    return False


class _ProxyValidationError(UpstreamToolError, ValueError):
    """Raised when proxied arguments fail upstream inputSchema validation.

    The text is scoped-mcp's own (the failing keyword and an identifier-only path), never
    jsonschema's message, which quotes the upstream schema. It is still an
    ``UpstreamToolError``, so ``@audited`` runs it through the response filter, as it does
    all text derived from an upstream.
    """

    def __str__(self) -> str:
        return self.upstream_text


def _decoded_len(b64: str) -> int:
    """Decoded size of a base64 string, measured on the string as sent.

    The cap is on bytes delivered, not on the encoding, which is a third larger. Nothing
    is stripped first: whitespace or ``=`` padding are forwarded too, and stripping them
    let a 20 MiB run of spaces measure as 8 bytes. A well-formed string is over-counted
    by at most two padding bytes.

    The field is a plain ``str`` with no base64 check, so a non-ASCII string is not base64
    at all, and each character can be four bytes on the wire. That is measured as its
    full UTF-8 length, undiscounted.
    """
    if not b64.isascii():
        return len(b64.encode("utf-8", "surrogatepass"))
    return len(b64) * 3 // 4


def _side_bytes(model: Any) -> int:
    """Bytes a block forwards besides its binary field: extra fields, ``_meta``, annotations.

    mcp.types models allow extra fields and FastMCP forwards them, so an upstream could
    otherwise put any amount of data next to a tiny image. Zero for an ordinary block.
    """
    total = 0
    for part in (model.model_extra, model.meta, getattr(model, "annotations", None)):
        if part:
            total += len(to_json(part))
    return total


def _binary_size(block: Any) -> tuple[str, str | None, int] | None:
    """Return (kind, mime, size) for a block that carries binary data, else None.

    The size is the decoded binary plus whatever the block carries beside it.
    """
    if isinstance(block, (ImageContent, AudioContent)):
        return block.type, block.mimeType, _decoded_len(block.data) + _side_bytes(block)
    if isinstance(block, EmbeddedResource) and isinstance(block.resource, BlobResourceContents):
        res = block.resource
        size = _decoded_len(res.blob) + _side_bytes(res) + _side_bytes(block)
        return "resource", res.mimeType, size
    return None


def _cap_binary_blocks(content: list[Any], max_binary_bytes: int, module: str, tool: str) -> list:
    """Replace each binary block over ``max_binary_bytes`` with a text stub (vikunja#1071).

    The other blocks are kept in order, so ``[image, deeplink]`` with an oversized image
    still delivers the deeplink. ``0`` disables the cap. The drop is logged to ops with
    sizes only, never the payload.
    """
    if max_binary_bytes <= 0:
        return content
    capped: list[Any] = []
    for block in content:
        measured = _binary_size(block)
        if measured is None or measured[2] <= max_binary_bytes:
            capped.append(block)
            continue
        kind, mime, size = measured
        safe_mime = mime if mime and _MIME_RE.fullmatch(mime) else "unknown"
        _ops_log.warning(
            "mcp_proxy_binary_dropped",
            module=module,
            tool=tool,
            kind=kind,
            mime=safe_mime,
            size_bytes=size,
            cap_bytes=max_binary_bytes,
        )
        capped.append(
            TextContent(
                type="text",
                text=(
                    f"[scoped-mcp: {kind} {safe_mime} of {size} bytes dropped;"
                    f" cap {max_binary_bytes}]"
                ),
            )
        )
    return capped


def _unwrap_result(
    result: Any,
    max_binary_bytes: int = DEFAULT_MAX_BINARY_BYTES,
    module: str = "",
    tool: str = "",
) -> Any:
    """Turn an upstream ``CallToolResult`` into the proxy tool's return value.

    - Any non-text block (image, audio, embedded resource, resource link): return the
      content blocks unchanged, so FastMCP forwards every one of them. Joining the text
      here used to drop the rest silently — grafana-mcp's ``get_panel_image`` returns
      ``[image, text deeplink]`` and agents only ever saw the deeplink (vikunja#1070).
      This wins over ``result.data``: the proxied tool declares no output schema, so
      structured data would reach the agent as JSON text and the image would be lost.
      Upstreams that follow the spec also put that JSON in a text block.
      A binary block over ``max_binary_bytes`` (decoded) is replaced by a text stub.
    - Otherwise structured data, if the upstream declared an output schema, converted to
      plain JSON types so the response filter can scan it.
    - Otherwise the text blocks joined with newlines (empty content passes through).
    """
    content = result.content or []
    if any(not isinstance(block, TextContent) for block in content):
        # SECURITY: each binary block is capped at max_binary_bytes (decoded size, default
        # 10 MiB) and replaced by a text stub when over it. Was SECURITY[deferred]; fixed
        # in v1.19.0, vikunja#1071. Audit: 2026-10-11/scoped-mcp-proxy-content-1070 F-04.
        # SECURITY[accepted]: images reach the agent and text filters cannot screen pixels
        # (prompt injection via rendered text). Only grafana-mcp renders of the operator's
        # own dashboards produce images today; revisit before proxying an external image tool.
        # Audit: 2026-10-11/scoped-mcp-proxy-content-1070 F-05.
        return _cap_binary_blocks(content, max_binary_bytes, module, tool)
    if result.data is not None:
        # The FastMCP client hydrates a model-typed output into a generated class, which
        # the response filter cannot walk, so it reached the agent unscanned. Plain JSON
        # types only.
        return to_jsonable_python(result.data)
    texts = [block.text for block in content]
    return "\n".join(texts) if texts else content


def _upstream_error_text(result: Any, tool: str) -> str:
    """The message fastmcp's client would have raised for an ``isError`` result."""
    content = result.content or []
    if content and isinstance(content[0], TextContent):
        return content[0].text
    return f"Tool '{tool}' returned an error"


class McpProxyModule(ToolModule):
    name: ClassVar[str] = "mcp_proxy"
    # scoping=None: mcp_proxy forwards to upstream servers that carry their own
    # access model. Room/resource scoping for upstream services (e.g. which Matrix
    # rooms an agent may read/write) must be enforced at the upstream token level —
    # issue a per-agent token with the required scope, not a shared operator token.
    # Attempting to enforce scope here would require parsing every upstream tool's
    # semantics, which is not feasible generically (M-01).
    scoping = None
    required_credentials: ClassVar[list[str]] = []

    def __init__(self, agent_ctx: Any, credentials: dict, config: dict) -> None:
        super().__init__(agent_ctx, credentials, config)

        # Set by the registry after instantiation to the manifest key (e.g. "agent-bus").
        # Used as the server key for hook lookups in run_before_hooks().
        self._manifest_key: str = ""

        # Every config.get() key below must be in mcp_proxy_config.KNOWN_CONFIG_KEYS
        # (a test enforces it). Anything else is reported, not silently ignored.
        for key in proxy_cfg.unknown_keys(config):
            _ops_log.warning("mcp_proxy_unknown_config_key", key=key)

        # Before anything below logs or iterates a value: a scalar `env` was sorted into
        # its characters and logged, and a scalar denylist denied nothing.
        problems = proxy_cfg.validate_proxy_config(config)
        if problems:
            raise ValueError("mcp_proxy: " + "; ".join(problems))

        self._url: str | None = config.get("url")
        self._command: str | None = config.get("command")
        self._args: list[str] = config.get("args", [])
        self._env: dict[str, str] = config.get("env", {}) or {}
        self._headers: dict[str, str] = config.get("headers") or {}

        if not self._url and not self._command:
            raise ValueError("mcp_proxy requires either 'url' or 'command' in config")
        if self._url and self._command:
            raise ValueError("mcp_proxy: specify 'url' OR 'command', not both")
        if self._headers and self._command:
            _log.warning(
                "mcp_proxy_headers_ignored",
                reason="headers config has no effect on stdio transport",
            )
        if self._env and self._url:
            # Mirror of the headers warning above. Without it, an `env` block on an
            # HTTP module is accepted in silence and looks configured — the same
            # shape of misreading vikunja#436 recorded, where a missing credential
            # was indistinguishable from a disabled upstream feature.
            # Key names only, never values: env is a common secret carrier.
            _log.warning(
                "mcp_proxy_env_ignored",
                reason="env config has no effect on http transport (nothing is spawned)",
                env_keys=sorted(self._env),
            )

        self._forward_identity: bool = bool(config.get("forward_identity", False))
        if self._forward_identity and self._command:
            _log.warning(
                "mcp_proxy_forward_identity_ignored",
                reason="forward_identity has no effect on stdio transport",
            )
        self._result_attributes: list[dict[str, str]] = list(config.get("result_attributes") or [])

        allowlist = config.get("tool_allowlist", [])
        denylist = config.get("tool_denylist", [])
        self._tool_allowlist: set[str] = set(allowlist) if allowlist else set()
        self._tool_denylist: set[str] = set(denylist)
        self._discovery_timeout: float = float(config.get("discovery_timeout_seconds", 10.0))
        timeout = config.get("call_timeout")
        self._call_timeout: float | None = float(timeout) if timeout is not None else None

        cap_override = config.get("max_binary_bytes")
        if cap_override is not None and (
            isinstance(cap_override, bool) or not isinstance(cap_override, int) or cap_override < 0
        ):
            raise ValueError("mcp_proxy: max_binary_bytes must be an integer >= 0")
        self._max_binary_bytes_override: int | None = cap_override
        # Set by the registry after instantiation from manifest.content_limits, the same
        # way it sets _manifest_key. The per-module override wins over it.
        self._global_max_binary_bytes: int = DEFAULT_MAX_BINARY_BYTES
        self._client_handle: Any | None = None  # outer Client for stdio — retained for __aexit__
        self._persistent_client: Any | None = None  # return value of __aenter__; used for calls
        # Serializes dead-transport reconnects so N concurrent callers that hit the same broken
        # pipe don't each tear down and replace the handle (F-02). Created here (outside the
        # event loop) — asyncio.Lock binds to the running loop lazily on first use.
        self._reconnect_lock = asyncio.Lock()
        # Bumped, under the lock, each time the persistent client is replaced or dropped.
        # A caller remembers the generation it called on, so after waiting for the lock
        # it can tell "someone already handled my failure" from "this is still my
        # failure", whatever the client attribute holds now.
        self._client_generation: int = 0
        # True only while the last reconnect attempt failed. "No client" alone is ambiguous:
        # a client retired after a timeout also leaves none, and the next call should
        # reconnect, not be told a reconnect failed. A call in flight on the retired client
        # fails as outcome-unknown instead (_outcome_unknown).
        self._reconnect_failed: bool = False
        # Generations retired by a call_timeout. A call that was in flight on one of them
        # was delivered, so it must not be retried or blamed on the upstream. Only recent
        # ones can still have a call in flight.
        self._retired_generations: collections.deque[int] = collections.deque(maxlen=64)

        # {upstream_tool_name: inputSchema_dict | None} — populated at discovery, refreshed
        # on stdio reconnect via _refresh_schemas(). Used by proxy_call to validate arguments
        # against the upstream-declared JSON Schema before forwarding the call.
        self._schemas: dict[str, dict[str, Any] | None] = {}
        # {upstream_tool_name: (schema, validator)}: the validator built for the schema
        # object now in _schemas. Rebuilt whenever _schemas holds a different object.
        self._validators: dict[str, tuple[dict[str, Any], Any]] = {}

        # The normalized names actually registered as proxy methods, in discovery order.
        # Kept separately from _schemas (which is keyed by the RAW upstream name) because
        # this is what tool_inventory() reports, and the raw name is upstream-controlled:
        # an upstream could advertise a tool whose name carries markup, newlines or
        # control characters, and the inventory flows into an agent's context and from
        # there into whatever that agent renders it with. The normalized form is
        # ``[a-zA-Z0-9_]+`` by construction, and is also the truthful answer to what this
        # proxy registered.
        self._registered_names: list[str] = []
        # Normalized names of upstream tools refused at discovery because their schema
        # needs a $ref only a fetch could resolve, or is not a valid JSON Schema.
        # Reported by tool_inventory().
        self._refused_names: list[str] = []

        # Discover tools synchronously at init time (before event loop starts).
        self._proxy_methods: list[Any] = asyncio.run(
            asyncio.wait_for(self._discover_tools(), timeout=self._discovery_timeout)
        )

        # When this instance's tool set was determined. Discovery happens exactly once,
        # here, and is never widened afterwards (see _refresh_schemas_from_client) — so
        # this timestamp bounds how stale the exposed surface can be. It is NOT always
        # the process start time: a module that failed init and was later recovered by
        # the self-healer re-discovers, and this moves while the process does not.
        self._discovered_at: str = datetime.now(UTC).isoformat()

    @property
    def max_binary_bytes(self) -> int:
        """The binary block cap in force: the module override, else the manifest value."""
        if self._max_binary_bytes_override is not None:
            return self._max_binary_bytes_override
        return self._global_max_binary_bytes

    def tool_inventory(self, include_names: bool = False) -> dict[str, Any]:
        """Return what this proxy actually registered from its upstream.

        The registry surfaces this through ``scoped_mcp_status``, ``GET /health``
        and the health file so an external drift check can compare like-for-like:
        two agents proxying the same upstream with the same filtering must report
        the same ``tool_count``, and a mismatch is unambiguous drift — one of them
        is running against a tool set the upstream no longer has (vikunja#517).

        ``allowlisted``/``denylisted`` are what make that comparison sound: a
        count difference between an allowlisted and an unfiltered agent is
        expected, not drift.

        SECURITY: counts, booleans and a timestamp only. ``include_names`` adds
        the registered tool names and nothing else — never a schema, a URL, a
        header, or a credential. ``/health`` is unauthenticated, so the registry
        calls this with ``include_names=False`` there and on the health file;
        only the authenticated ``scoped_mcp_status`` tool passes True.

        The names reported are the **normalized** ones this proxy registered, not
        the raw upstream strings. The raw name is upstream-controlled and this
        payload lands in an agent's context, from where the agent may render it
        into Matrix or a tracker ticket — escaping belongs to those destinations
        and cannot be assumed here, so the value is constrained to
        ``[a-zA-Z0-9_]+`` at the source instead (IV-01/OE-01).
        """
        inventory: dict[str, Any] = {
            "tool_count": len(self._schemas),
            "transport": "http" if self._url else "stdio",
            "allowlisted": bool(self._tool_allowlist),
            "denylisted": bool(self._tool_denylist),
            "discovered_at": self._discovered_at,
            "refused_count": len(self._refused_names),
        }
        if include_names:
            inventory["tools"] = sorted(self._registered_names)
            inventory["refused_tools"] = sorted(self._refused_names)
        return inventory

    def _transport(
        self, extra_headers: dict[str, str] | None = None
    ) -> str | dict | StreamableHttpTransport:
        """Return a fastmcp.Client-compatible transport spec.

        ``extra_headers`` are per-call (forward_identity) and merge over the static
        manifest ``headers``; validation keeps the two from naming the same header.
        """
        if self._url:
            headers = {**self._headers, **(extra_headers or {})}
            if headers:
                return StreamableHttpTransport(url=self._url, headers=headers)
            return self._url
        spec: dict = {"command": self._command, "args": self._args}
        if self._env:
            spec["env"] = self._env
        return {"mcpServers": {"upstream": spec}}

    async def _discover_tools(self) -> list[Any]:
        """Connect to upstream, enumerate tools, build proxy callables.

        Also populates ``self._schemas`` with each upstream tool's ``inputSchema``
        for use by per-call argument validation.
        """
        async with Client(self._transport()) as client:
            upstream_tools = await client.list_tools()

        methods = []
        seen_safe: set[str] = set()
        for upstream_tool in upstream_tools:
            tool_name: str = upstream_tool.name

            if self._tool_allowlist and tool_name not in self._tool_allowlist:
                continue
            if tool_name in self._tool_denylist:
                continue

            safe = re.sub(r"[^a-zA-Z0-9_]", "_", tool_name)
            if safe and safe[0].isdigit():
                safe = f"tool_{safe}"
            schema = _coerce_schema(getattr(upstream_tool, "inputSchema", None))
            refusal = _schema_refusal(schema) if schema is not None else None
            if refusal is not None:
                # Refused here, once, rather than fetched (or failed) on every call.
                _ops_log.warning(
                    "mcp_proxy_tool_refused",
                    module=self.name,
                    tool=safe,
                    reason=refusal,
                )
                self._refused_names.append(safe)
                continue
            if safe in seen_safe:
                # The normalized name only: this text reaches scoped_mcp_status, and the
                # raw name is upstream-controlled.
                raise ValueError(
                    f"mcp_proxy: two upstream tools normalize to '{safe}' — use "
                    f"tool_allowlist or tool_denylist to exclude one"
                )
            seen_safe.add(safe)
            self._registered_names.append(safe)

            self._schemas[tool_name] = schema

            method = self._make_proxy_method(tool_name)
            methods.append(method)

        return methods

    async def _refresh_schemas_from_client(self, client: Any) -> None:
        """Re-fetch tools/list from an already-open client and update the schema cache.

        Filters via the same allowlist/denylist as ``_discover_tools`` so a
        refresh can never widen the exposed tool surface — a malicious or
        misconfigured upstream that suddenly advertises new tools cannot use a
        refresh to bypass the operator's allowlist.

        Update semantics — never demote validation:
        - Tools that disappear from the refresh response keep their existing
          schema. The proxy method built at __init__ remains callable, so we
          must never silently downgrade validation for it (audit M1).
        - A tool that returns from the refresh with no schema (None) does NOT
          overwrite an existing non-None schema. Strict-stays-strict.
        - A tool that returns with a new schema overwrites the prior one.

        Refresh failures are logged at warning and leave the existing cache
        intact (fail-safe: stale-but-restrictive over no validation at all).
        """
        try:
            upstream_tools = await client.list_tools()
        except Exception as e:
            _log.warning(
                "mcp_proxy_schema_refresh_failed",
                module=self.name,
                error=type(e).__name__,
            )
            return

        for t in upstream_tools:
            tool_name = t.name
            if self._tool_allowlist and tool_name not in self._tool_allowlist:
                continue
            if tool_name in self._tool_denylist:
                continue
            if tool_name not in self._schemas:
                continue  # refused or new since discovery: a refresh never adds a tool
            new_schema = _coerce_schema(getattr(t, "inputSchema", None))
            # Never demote a known-strict schema to None.
            if new_schema is None and self._schemas.get(tool_name) is not None:
                continue
            refusal = _schema_refusal(new_schema) if new_schema is not None else None
            if refusal is not None:
                _log.warning(
                    "mcp_proxy_schema_refresh_refused",
                    module=self.name,
                    reason=refusal,
                )
                continue
            self._schemas[tool_name] = new_schema

    async def startup(self) -> None:
        if self._command:  # stdio transport — open persistent subprocess
            self._client_handle = Client(self._transport())
            self._persistent_client = await self._client_handle.__aenter__()
            # Refresh schemas against the live persistent connection so a
            # restart of this server picks up any upstream-side schema changes
            # that landed between __init__ discovery and lifespan startup.
            await self._refresh_schemas_from_client(self._persistent_client)

    async def shutdown(self) -> None:
        if self._client_handle is not None:
            await self._client_handle.__aexit__(None, None, None)
            self._client_handle = None
            self._persistent_client = None

    async def _reconnect_persistent(self, failed_generation: int) -> Any:
        """Re-open the persistent stdio upstream client (single attempt); return it.

        ``failed_generation`` is the ``_client_generation`` the caller saw when its call
        failed, or when it found no client. Serialized by ``self._reconnect_lock``:

        - Generation moved on: a concurrent caller already dealt with it (F-02). Return
          the client it left, so this caller retries on it. If that attempt failed, the
          client is None and this raises ``UpstreamUnavailable``: a waiter does not
          retry a reconnect that has just failed.
        - Otherwise reconnect: best-effort cleanup of the old handle, a fresh Client
          opened as in startup(), schemas refreshed. On failure the module is left with
          no client, and the next call that finds it so tries once more.

        The generation moves when an attempt starts and again when it ends, success or
        not, so a caller queued behind an attempt takes its outcome.
        The persistent client is never silently swapped for a subprocess per call: a
        stdio module without one reconnects or fails.
        """
        async with self._reconnect_lock:
            if self._client_generation != failed_generation:
                if self._persistent_client is not None:
                    return self._persistent_client
                if self._reconnect_failed:
                    raise UpstreamUnavailable(
                        "mcp_proxy: the stdio upstream is not connected (reconnect failed)"
                    )
                # Retired (call_timeout), not failed: this caller makes the attempt.
            self._client_generation += 1
            old = self._client_handle
            self._client_handle = None
            self._persistent_client = None
            if old is not None:
                # old transport already broken — cleanup errors are expected, ignore them
                with contextlib.suppress(Exception):
                    await old.__aexit__(None, None, None)
            handle = Client(self._transport())
            try:
                client = await handle.__aenter__()
            except Exception as exc:
                self._reconnect_failed = True
                _log.warning(
                    "mcp_proxy_reconnect_failed", module=self.name, error=type(exc).__name__
                )
                raise UpstreamUnavailable(
                    "mcp_proxy: the stdio upstream is not connected "
                    f"(reconnect failed: {type(exc).__name__})"
                ) from None
            finally:
                # Moves again on the way out, success or not: a caller that found no
                # client while this attempt ran must take its outcome, not start another.
                self._client_generation += 1
            self._client_handle = handle
            self._persistent_client = client
            self._reconnect_failed = False
            await self._refresh_schemas_from_client(client)
            return client

    async def _retire_persistent(self, generation: int) -> None:
        """Drop the persistent client after a call on it timed out.

        A stdio upstream that left one reply unanswered may be stuck, and its pipe still
        owes that reply. The next call reconnects instead of queueing behind it. A call
        still in flight on the old pipe has already been delivered and may have run, so
        it is neither retried nor reported as upstream output: it fails with
        ``UpstreamUnavailable`` saying the outcome is unknown (``_outcome_unknown``).
        """
        async with self._reconnect_lock:
            if self._client_generation != generation:
                return  # already replaced
            # Recorded before the pipe closes, so every caller it fails finds it here.
            self._retired_generations.append(generation)
            self._client_generation += 1
            old = self._client_handle
            self._client_handle = None
            self._persistent_client = None
            self._reconnect_failed = False
            _log.warning("mcp_proxy_client_retired", module=self.name, reason="call_timeout")
            if old is not None:
                with contextlib.suppress(Exception):
                    await old.__aexit__(None, None, None)

    def _outcome_unknown(self, generation: int, tool: str) -> UpstreamUnavailable | None:
        """The error for a stdio call whose client was retired under it, else None."""
        if not self._command or generation not in self._retired_generations:
            return None
        _log.warning("mcp_proxy_call_outcome_unknown", module=self.name, tool=tool)
        return UpstreamUnavailable(
            f"mcp_proxy: the connection to the upstream was reset while {tool!r} was in "
            "flight, after another call timed out. This call may have run upstream; "
            "check before retrying it."
        )

    def _identity_headers(self) -> dict[str, str]:
        """The forward_identity headers for the in-flight call; only valid values are sent.

        Run and task ids come from session.call_identity(), the call's attribution
        verdict: an id the launch-record binding or the owner guard refused is not
        sent. The session id is this broker's per-client id. A missing value is
        omitted, never sent empty.
        """
        from ..audit import SESSION_ID
        from ..identity import resolve_request_identity
        from ..session import call_identity

        headers: dict[str, str] = {}
        run_id, task_id = call_identity(getattr(self.agent_ctx, "agent_type", "unknown"))
        if run_id:
            headers[proxy_cfg.RUN_ID_HEADER] = run_id
        if task_id:
            headers[proxy_cfg.TASK_ID_HEADER] = task_id
        agent_id = getattr(self.agent_ctx, "agent_id", "unknown")
        session_id = resolve_request_identity(agent_id, SESSION_ID).session_id
        if session_id and proxy_cfg.SESSION_ID_RE.fullmatch(session_id):
            headers[proxy_cfg.SESSION_ID_HEADER] = session_id
        return headers

    def _record_result_attributes(self, upstream_tool_name: str, result: Any) -> None:
        """Count the configured result values onto the in-flight call's audit record.

        Reads the raw upstream result and never changes it. Any failure is recorded as
        ``result_attrs_error: <class>`` and swallowed: an extractor never fails or alters
        a call.
        """
        if not self._result_attributes:
            return
        names = {upstream_tool_name, f"{self._manifest_key}_{upstream_tool_name}"}
        wanted = [e for e in self._result_attributes if e["tool"] in names]
        if not wanted:
            return
        from ..audit import annotate_call

        attrs: dict[str, dict[str, int]] = {}
        errors: dict[str, str] = {}
        try:
            payload = proxy_cfg.result_payload(
                getattr(result, "structured_content", None), getattr(result, "content", None)
            )
        except Exception as exc:
            annotate_call(result_attrs_error=type(exc).__name__)
            return
        for ext in wanted:
            try:
                attrs[ext["name"]] = proxy_cfg.count_values(payload, ext["path"], ext["transform"])
            except Exception as exc:
                errors[ext["name"]] = type(exc).__name__
        if attrs:
            annotate_call(result_attrs=attrs)
        if errors:
            annotate_call(result_attrs_error=errors)

    def _validator_for(self, upstream_tool_name: str, schema: dict[str, Any]) -> Any:
        """The cached validator for ``schema``, built if the cache holds another schema."""
        cached = self._validators.get(upstream_tool_name)
        if cached is not None and cached[0] is schema:
            return cached[1]
        validator = _build_validator(schema)
        self._validators[upstream_tool_name] = (schema, validator)
        return validator

    def _validate_arguments(self, upstream_tool_name: str, kwargs: dict[str, Any]) -> None:
        """Validate kwargs against the cached upstream inputSchema.

        On schema mismatch raises ``_ProxyValidationError``, whose text names only the
        failing keyword and where it failed: jsonschema's own message quotes the upstream
        schema (``enum`` values, a ``const``, a ``pattern``, a whole ``not`` subschema).
        Logs a warning to the audit stream with the tool name, the failing keyword and
        path, and the *names* of the supplied arguments — never the values.
        """
        schema = self._schemas.get(upstream_tool_name)
        if schema is None:
            _log.debug(
                "mcp_proxy_no_schema",
                module=self.name,
                tool=upstream_tool_name,
            )
            return
        safe = re.sub(r"[^a-zA-Z0-9_]", "_", upstream_tool_name)
        try:
            validator = self._validator_for(upstream_tool_name, schema)
        except Exception as e:
            # Discovery and refresh refuse such a schema, so only a cache edited some other
            # way gets here. A SchemaError's text is the schema itself: never passed on.
            _log.warning(
                "mcp_proxy_schema_invalid",
                module=self.name,
                tool=upstream_tool_name,
                error=type(e).__name__,
            )
            raise _ProxyValidationError(
                f"mcp_proxy: arguments to {safe!r} could not be validated: "
                "the upstream schema is not a valid JSON Schema"
            ) from None
        try:
            error = jsonschema.exceptions.best_match(validator.iter_errors(kwargs))
        except referencing.exceptions.Unresolvable as e:
            # Discovery refuses such a schema, so only a cache edited some other way gets
            # here. Refused without the fetch, and without the ref's text.
            _log.warning(
                "mcp_proxy_schema_ref_unresolvable",
                module=self.name,
                tool=upstream_tool_name,
                argument_keys=sorted(kwargs.keys()),
            )
            raise _ProxyValidationError(
                f"mcp_proxy: arguments to {safe!r} could not be validated: "
                "the upstream schema has a $ref that is not resolved locally"
            ) from e
        if error is None:
            return
        keyword = error.validator if isinstance(error.validator, str) else "schema"
        where = _describe_path(error.absolute_path)
        # The keyword and the path, never error.message: it quotes the rejected value.
        _log.warning(
            "mcp_proxy_schema_validation_failed",
            module=self.name,
            tool=upstream_tool_name,
            validator=keyword,
            path=where,
            argument_keys=sorted(kwargs.keys()),
        )
        detail = f"the {keyword!r} check failed at {where}"
        if keyword == "required" and isinstance(error.validator_value, list):
            instance = error.instance if isinstance(error.instance, dict) else {}
            missing = [
                n
                for n in error.validator_value
                if isinstance(n, str) and n not in instance and _SHOWABLE_PATH_RE.fullmatch(n)
            ]
            if missing:
                detail += f" (missing: {', '.join(repr(n) for n in missing)})"
        raise _ProxyValidationError(
            f"mcp_proxy: arguments to {safe!r} failed schema validation: {detail}"
        ) from None

    @staticmethod
    def _signature_from_schema(
        schema: dict[str, Any] | None,
    ) -> tuple[inspect.Signature, dict[str, str]]:
        """Build an explicit inspect.Signature from an MCP inputSchema.

        fastmcp rejects tool functions whose signature contains **kwargs, so each
        proxied tool gets a synthesized signature derived from the upstream-declared
        inputSchema properties. The proxy body keeps **kwargs and receives args as
        keywords at call time.

        This signature is NOT private to the proxy: FastMCP derives the inputSchema it
        advertises to clients from these annotations, so whatever is lost here is lost
        from the published schema too. A narrowing is therefore not recoverable by
        _validate_arguments() — that runs against the full upstream schema and would
        accept the value, but the client rejects it first against the narrower schema
        it was given, so the call never arrives. This docstring previously argued a
        lossy mapping was safe *because* of _validate_arguments; that reasoning holds
        for the call path and is wrong for the advertise path, and it is what let
        vikunja#755 through. Widen rather than narrow when a type cannot be expressed.

        Returns (signature, rename_map) where rename_map maps a sanitized Python
        parameter name back to the original upstream property name. Upstream names
        that are not valid Python identifiers or are reserved keywords are sanitized;
        proxy_call un-renames before forwarding.
        """
        json_py = {
            "string": str,
            "integer": int,
            "number": float,
            "boolean": bool,
            "array": list,
            "object": dict,
        }

        def py_type(prop: dict) -> Any:
            """Map one JSON Schema property to a Python annotation.

            Both union spellings are handled, and both are handled the same way:

              ``type: [X, null]``            — the JSON Schema list form
              ``anyOf: [{type: X}, {...}]``  — emitted by pydantic/FastMCP for
                                               ``Optional[T]`` and for genuine unions

            A *single* non-null branch is ``Optional[T]`` and annotates as ``T``.
            **Two or more non-null branches are a real union and must annotate as a
            real union** (``int | str``), because FastMCP derives the advertised
            inputSchema from this annotation — so collapsing to the first branch does
            not merely lose precision internally, it publishes a narrower schema than
            the upstream declared and clients then reject values the upstream accepts
            (SMCP-42 / vikunja#755). The collapse was also branch-order dependent:
            ``anyOf:[integer,string]`` narrowed to ``int`` and ``anyOf:[string,integer]``
            to ``str``, so which values an agent could pass depended on the order the
            upstream happened to emit.

            Any branch this mapping cannot express falls back to ``Any`` for the whole
            property. That direction is deliberate: ``Any`` publishes no constraint, so
            it is never narrower than upstream, and ``_validate_arguments`` still checks
            every call against the full upstream schema. Narrowing is the failure mode
            that silently removes capability; widening is caught on the call path.
            """
            t = prop.get("type")
            if isinstance(t, list):
                branches: list[Any] = [x for x in t if x != "null"]
            elif t is None:
                any_of = prop.get("anyOf", [])
                # A branch is "null" only if it says so. Anything else is a real branch,
                # including one carrying no "type" at all (a $ref, or an enum-only
                # branch) — those are kept here precisely so they can force the Any
                # fallback below rather than being filtered out and letting a lone
                # typed sibling narrow the property.
                branches = []
                for x in any_of:
                    if not isinstance(x, dict):
                        branches.append(None)  # unmappable — forces Any
                        continue
                    branch_type = x.get("type")
                    if branch_type == "null":
                        continue
                    if isinstance(branch_type, list):
                        # The two union spellings nested: an anyOf branch that is itself
                        # a `type: [...]` list. Valid JSON Schema, just an unusual way to
                        # write it. Flatten rather than widen — the flattened union is
                        # exactly what the upstream declared, where Any would drop a
                        # constraint we can in fact express. (SMCP-42 audit, LOW-1)
                        branches.extend(b for b in branch_type if b != "null")
                    else:
                        branches.append(branch_type)
            elif isinstance(t, str):
                return json_py.get(t, Any)
            else:
                # `type` present but neither a string nor a list — malformed upstream.
                return Any

            if not branches:
                # No non-null branch at all (e.g. type: ["null"]) — nothing to express.
                return Any
            # The isinstance guard matters as much as the mapping. An unhashable branch
            # value (a list, from the nested spelling above) raises TypeError out of
            # json_py.get, and _discover_tools has no per-tool try/except — so one odd
            # schema aborted discovery for the whole module and denied every tool from
            # that upstream. Unmappable must widen, never raise. (SMCP-42 audit, LOW-1)
            mapped = [json_py.get(b) if isinstance(b, str) else None for b in branches]
            if any(m is None for m in mapped):
                return Any
            # dict.fromkeys dedupes while preserving upstream branch order, so the
            # published anyOf reads in the same order the upstream declared it.
            unique = list(dict.fromkeys(mapped))
            if len(unique) == 1:
                return unique[0]
            return functools.reduce(operator.or_, unique)

        rename: dict[str, str] = {}
        used: set[str] = set()

        def safe_param(name: str) -> str:
            base = re.sub(r"[^a-zA-Z0-9_]", "_", name)
            if not base or base[0].isdigit():
                base = f"p_{base}"
            while keyword.iskeyword(base) or not base.isidentifier() or base in used:
                base = f"{base}_"
            used.add(base)
            if base != name:
                rename[base] = name
            return base

        empty = inspect.Signature(parameters=[]), rename
        if not isinstance(schema, dict):
            return empty
        props = schema.get("properties", {})
        if not isinstance(props, dict):
            return empty
        required = set(schema.get("required", []) or [])

        params: list[inspect.Parameter] = []
        # required (no default) must precede optional for POSITIONAL_OR_KEYWORD
        for name, prop in props.items():
            if name in required:
                params.append(
                    inspect.Parameter(
                        safe_param(name),
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        annotation=py_type(prop if isinstance(prop, dict) else {}),
                    )
                )
        for name, prop in props.items():
            if name not in required:
                prop = prop if isinstance(prop, dict) else {}
                params.append(
                    inspect.Parameter(
                        safe_param(name),
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        annotation=py_type(prop),
                        default=prop.get("default", None),
                    )
                )
        return inspect.Signature(parameters=params), rename

    async def _forward(
        self, upstream_tool_name: str, kwargs: dict[str, Any], used: list[int]
    ) -> Any:
        """Send one tools/call upstream and return the raw ``CallToolResult``.

        ``used[0]`` is set to the client generation each stdio attempt runs on, so a
        caller whose deadline expires retires the client it was actually waiting on.
        """
        if self._command or self._persistent_client is not None:
            # stdio: reuse the persistent subprocess opened in startup().
            # The single subprocess is shared across all concurrent calls — MCP
            # JSON-RPC multiplexes requests by id, but the subprocess stdin/stdout
            # are a single pipe. This is a reliability concern under high concurrency
            # (I-01), not a security issue. HTTP upstreams (below) are unaffected —
            # each call opens a fresh connection.
            #
            # Under a long-lived scoped-mcp process (SMCP-15) this subprocess lives for
            # hours/days, so an upstream that dies or restarts leaves a dead pipe. On a
            # dead-transport error, reconnect once and retry transparently so the agent
            # never sees a spurious failure it would have to retry itself (plan item 4).
            # With no client at all (a failed reconnect, or one retired after a
            # timeout), this call makes the one reconnect attempt.
            generation = self._client_generation
            client = self._persistent_client
            if client is None:
                client = await self._reconnect_persistent(generation)
                generation = self._client_generation
            used[0] = generation
            try:
                return await client.call_tool(
                    upstream_tool_name, arguments=kwargs, raise_on_error=False
                )
            except Exception as exc:
                if not _is_reconnectable(exc):
                    raise
                # Retired by another call's timeout, not dead: this call was delivered.
                unknown = self._outcome_unknown(generation, upstream_tool_name)
                if unknown is not None:
                    raise unknown from None
                _log.warning(
                    "mcp_proxy_reconnect",
                    module=self.name,
                    tool=upstream_tool_name,
                    error=type(exc).__name__,
                )
                # Reconnect only if no concurrent caller has already, then retry once on
                # whatever client that leaves.
                client = await self._reconnect_persistent(generation)
                used[0] = self._client_generation
                return await client.call_tool(
                    upstream_tool_name, arguments=kwargs, raise_on_error=False
                )
        # HTTP: open a connection per call (cheap, stateless). The transport is
        # built per call so forward_identity's headers are this call's.
        extra = self._identity_headers() if self._forward_identity else None
        async with Client(self._transport(extra)) as client:
            return await client.call_tool(
                upstream_tool_name, arguments=kwargs, raise_on_error=False
            )

    def _make_proxy_method(self, upstream_tool_name: str) -> Any:
        """Create an async callable that forwards a single tool call upstream."""
        module = self
        _sig, _rename = self._signature_from_schema(self._schemas.get(upstream_tool_name))
        safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", upstream_tool_name)
        if safe_name and safe_name[0].isdigit():
            safe_name = f"tool_{safe_name}"

        def _client_failure(exc: BaseException, generation: int) -> Exception:
            """What to raise for a client exception that is not a transport or httpx error."""
            unknown = module._outcome_unknown(generation, safe_name)
            if unknown is not None:
                return unknown
            return UpstreamToolError(_exception_text(exc))

        async def proxy_call(**kwargs: Any) -> Any:
            if _rename:
                kwargs = {_rename.get(k, k): v for k, v in kwargs.items()}
            kwargs = {k: v for k, v in kwargs.items() if v is not None}
            module._validate_arguments(upstream_tool_name, kwargs)

            if module._manifest_key:
                from ..hooks import run_before_hooks

                kwargs = await run_before_hooks(module._manifest_key, upstream_tool_name, kwargs)

            # One deadline for the whole call, reconnect and retry included (#1679).
            # asyncio.timeout(None) never fires, so an unset call_timeout changes nothing.
            # Only the deadline this call set is turned into UpstreamTimeout.
            used = [module._client_generation]
            deadline = asyncio.timeout(module._call_timeout)
            try:
                async with deadline:
                    result = await module._forward(upstream_tool_name, kwargs, used)
            except TimeoutError as exc:
                if not deadline.expired():
                    # The client's own timeout, not call_timeout: its text is the client's
                    # or the upstream's, so it takes the same route as any client exception.
                    raise _client_failure(exc, used[0]) from None
                if module._command:
                    await module._retire_persistent(used[0])
                _log.warning(
                    "mcp_proxy_call_timeout",
                    module=module.name,
                    tool=safe_name,
                    timeout_seconds=module._call_timeout,
                )
                raise UpstreamTimeout(
                    f"mcp_proxy: upstream call to {safe_name!r} timed out after "
                    f"{module._call_timeout:g}s"
                ) from None
            except McpError as exc:
                # The session closing under a call retired by another call's timeout
                # raises this too; that is scoped-mcp's doing, not upstream output.
                unknown = module._outcome_unknown(used[0], safe_name)
                if unknown is not None:
                    raise unknown from None
                # A JSON-RPC error response to tools/call is the other form of upstream
                # error text: the client session raises it, it is not an isError result.
                # Same route as below, so @audited filters it.
                raise UpstreamToolError(exc.error.message) from None
            except Exception as exc:
                # Any other client exception can carry upstream text too: the client's
                # output-schema check quotes the whole structuredContent, and a pydantic
                # error quotes input values (code review 6a88d74eced47249). Route it
                # through @audited's response filter like an isError result. Transport
                # errors keep their own path (reconnect, UpstreamUnavailable), and httpx
                # errors keep audit's URL-free text.
                if _is_reconnectable(exc) or _is_httpx_error(exc):
                    raise
                raise _client_failure(exc, used[0]) from None
            if getattr(result, "is_error", False):
                # raise_on_error=False on every call above: fastmcp's default raises
                # ToolError(<upstream text>) here, which left proxy_call before @audited
                # could run the response filter (code review 39cb4061821cc549). @audited
                # filters upstream_text and turns it into the agent's tool error.
                raise UpstreamToolError(_upstream_error_text(result, upstream_tool_name))
            module._record_result_attributes(upstream_tool_name, result)
            return _unwrap_result(
                result,
                module.max_binary_bytes,
                module=module._manifest_key or module.name,
                tool=upstream_tool_name,
            )

        proxy_call.__name__ = safe_name
        proxy_call.__signature__ = _sig
        proxy_call.__annotations__ = {
            p.name: (p.annotation if p.annotation is not inspect.Parameter.empty else Any)
            for p in _sig.parameters.values()
        }
        proxy_call.__annotations__["return"] = Any

        # Required by _base.get_tool_methods() — marks this as a tool.
        proxy_call._is_tool = True
        proxy_call._tool_mode = "write"  # upstream tools have no mode metadata

        # Required by @audited — it uses fn.__self__ to find agent_ctx.
        proxy_call.__self__ = module

        # Exposed parameter name -> upstream name, for the argument filter: a rule may
        # name the parameter as the upstream declares it (``file-path``), while the
        # middleware sees the exposed name (``file_path``).
        proxy_call._param_aliases = dict(_rename)

        return proxy_call

    def get_tool_methods(self, mode: Any) -> list[Any]:
        """Override: return pre-built proxy callables, ignoring mode filter.

        Mode filtering doesn't apply to proxied tools — the upstream server
        defines its own access semantics. Use tool_allowlist/tool_denylist
        in config for tool-level access control.
        """
        return self._proxy_methods

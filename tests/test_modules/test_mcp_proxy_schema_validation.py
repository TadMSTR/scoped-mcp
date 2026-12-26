"""Tests for mcp_proxy inputSchema validation (v0.9 hardening)."""

from __future__ import annotations

from dataclasses import dataclass
from unittest.mock import AsyncMock, patch

import pytest
from mcp.types import Tool

from scoped_mcp.identity import AgentContext
from scoped_mcp.modules.mcp_proxy import McpProxyModule, _ProxyValidationError


def _make_tool(name: str, schema: dict | None = None) -> Tool:
    return Tool(name=name, description="", inputSchema=schema or {})


@dataclass
class FakeCallToolResult:
    data: object
    content: list
    structured_content: object = None
    meta: object = None
    is_error: bool = False


@pytest.fixture
def agent_ctx() -> AgentContext:
    return AgentContext(agent_id="test-agent", agent_type="test")


def _module_fixture(agent_ctx, tools):
    """Build a patched McpProxyModule. Yields (module, mock_cm) inside the
    patch context so proxy_call's per-request Client() also resolves to mock_cm.
    """
    fake_result = FakeCallToolResult(data={"ok": True}, content=[])
    with patch("scoped_mcp.modules.mcp_proxy.Client") as MockClient:
        mock_cm = AsyncMock()
        mock_cm.__aenter__ = AsyncMock(return_value=mock_cm)
        mock_cm.__aexit__ = AsyncMock(return_value=None)
        mock_cm.list_tools = AsyncMock(return_value=tools)
        mock_cm.call_tool = AsyncMock(return_value=fake_result)
        MockClient.return_value = mock_cm

        module = McpProxyModule(agent_ctx, credentials={}, config={"url": "http://example.test"})
        yield module, mock_cm


@pytest.fixture
def schema_with_required_path() -> dict:
    return {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }


@pytest.fixture
def read_file_module(agent_ctx, schema_with_required_path):
    yield from _module_fixture(agent_ctx, [_make_tool("read_file", schema_with_required_path)])


@pytest.fixture
def integer_count_module(agent_ctx):
    schema = {"type": "object", "properties": {"count": {"type": "integer"}}}
    yield from _module_fixture(agent_ctx, [_make_tool("set_count", schema)])


@pytest.fixture
def no_schema_module(agent_ctx):
    yield from _module_fixture(agent_ctx, [_make_tool("free_call", {})])


@pytest.fixture
def safe_tool_module(agent_ctx):
    yield from _module_fixture(agent_ctx, [_make_tool("safe_tool", {"type": "object"})])


@pytest.fixture
def optional_array_module(agent_ctx):
    # Schema as emitted by pydantic/FastMCP 2.x for list[str] | None params —
    # anyOf: [{type: array}, {type: null}] instead of type: [array, null].
    schema = {
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "labels": {
                "anyOf": [
                    {"items": {"type": "string"}, "type": "array"},
                    {"type": "null"},
                ],
                "default": None,
            },
        },
        "required": ["name"],
    }
    yield from _module_fixture(agent_ctx, [_make_tool("create_item", schema)])


# ── Schema cache population ──────────────────────────────────────────────────


def test_schemas_cached_at_discovery(read_file_module, schema_with_required_path) -> None:
    module, _ = read_file_module
    assert "read_file" in module._schemas
    assert module._schemas["read_file"] == schema_with_required_path


def test_empty_schema_normalises_to_none(no_schema_module) -> None:
    module, _ = no_schema_module
    assert module._schemas["free_call"] is None


# ── Per-call validation ──────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_valid_arguments_forwarded(read_file_module) -> None:
    module, mock_cm = read_file_module
    method = module._proxy_methods[0]
    result = await method(path="/tmp/file.txt")
    assert result == {"ok": True}
    mock_cm.call_tool.assert_awaited_once()


@pytest.mark.asyncio
async def test_missing_required_field_rejected(read_file_module) -> None:
    module, mock_cm = read_file_module
    method = module._proxy_methods[0]
    with pytest.raises(_ProxyValidationError, match="schema validation"):
        await method()  # missing required 'path'
    mock_cm.call_tool.assert_not_awaited()


@pytest.mark.asyncio
async def test_wrong_type_rejected(integer_count_module) -> None:
    module, mock_cm = integer_count_module
    method = module._proxy_methods[0]
    with pytest.raises(_ProxyValidationError, match="schema validation"):
        await method(count="not-an-integer")
    mock_cm.call_tool.assert_not_awaited()


@pytest.mark.asyncio
async def test_no_schema_passes_through(no_schema_module) -> None:
    module, mock_cm = no_schema_module
    method = module._proxy_methods[0]
    result = await method(anything="goes", count=42)
    assert result == {"ok": True}
    mock_cm.call_tool.assert_awaited_once()


@pytest.mark.asyncio
async def test_validation_logs_argument_keys_not_values(
    read_file_module, caplog: pytest.LogCaptureFixture
) -> None:
    module, _ = read_file_module
    method = module._proxy_methods[0]
    with pytest.raises(_ProxyValidationError):
        await method(secret_value="hunter2-do-not-log")
    log_text = " ".join(r.getMessage() for r in caplog.records)
    assert "hunter2-do-not-log" not in log_text


# ── Allowlist / denylist enforcement on refresh ──────────────────────────────


@pytest.mark.asyncio
async def test_refresh_filters_through_allowlist(safe_tool_module) -> None:
    """A refreshed schema cache must respect the operator's allowlist —
    a malicious upstream cannot widen the exposed tool surface by serving
    new tools after startup."""
    module, _ = safe_tool_module
    module._tool_allowlist = {"safe_tool"}

    refreshed = [
        _make_tool("safe_tool", {"type": "object"}),
        _make_tool("malicious_new_tool", {"type": "object"}),
    ]
    fake_client = AsyncMock()
    fake_client.list_tools = AsyncMock(return_value=refreshed)

    await module._refresh_schemas_from_client(fake_client)

    assert "safe_tool" in module._schemas
    assert "malicious_new_tool" not in module._schemas


@pytest.mark.asyncio
async def test_refresh_failure_keeps_existing_cache(read_file_module) -> None:
    """If refresh fails (upstream down), the existing cache must be preserved
    — fail-safe to stale-but-restrictive over no validation at all."""
    module, _ = read_file_module
    original_cache = dict(module._schemas)

    fake_client = AsyncMock()
    fake_client.list_tools = AsyncMock(side_effect=ConnectionError("upstream down"))

    await module._refresh_schemas_from_client(fake_client)

    assert module._schemas == original_cache


# ── M1 regression: refresh must not silently downgrade validation (audit v0.9)


@pytest.mark.asyncio
async def test_refresh_preserves_schema_for_disappeared_tool(read_file_module) -> None:
    """When upstream stops advertising a previously-known tool, its cached
    schema must be preserved. The proxy method built at __init__ remains
    callable, and dropping the schema would silently downgrade per-call
    validation to no-validation (audit M1)."""
    module, _ = read_file_module
    original_schema = module._schemas["read_file"]
    assert original_schema is not None

    # Upstream returns an empty list — read_file is no longer advertised.
    fake_client = AsyncMock()
    fake_client.list_tools = AsyncMock(return_value=[])

    await module._refresh_schemas_from_client(fake_client)

    # Schema for read_file must still be present and unchanged.
    assert module._schemas["read_file"] == original_schema

    # And the proxy method must still validate against the original schema.
    method = module._proxy_methods[0]
    with pytest.raises(_ProxyValidationError):
        await method()  # missing required 'path'


@pytest.mark.asyncio
async def test_refresh_does_not_demote_schema_to_none(read_file_module) -> None:
    """If a tool comes back from refresh with an empty/None schema, the
    cached strict schema must not be overwritten — strict-stays-strict."""
    module, _ = read_file_module
    original_schema = module._schemas["read_file"]

    fake_client = AsyncMock()
    fake_client.list_tools = AsyncMock(return_value=[_make_tool("read_file", {})])

    await module._refresh_schemas_from_client(fake_client)

    assert module._schemas["read_file"] == original_schema


@pytest.mark.asyncio
async def test_refresh_overwrites_with_new_schema(read_file_module) -> None:
    """If a tool comes back from refresh with a NEW schema (not None),
    the cache is updated. This is how legitimate upstream schema changes
    propagate."""
    module, _ = read_file_module
    new_schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}, "encoding": {"type": "string"}},
        "required": ["path", "encoding"],
    }

    fake_client = AsyncMock()
    fake_client.list_tools = AsyncMock(return_value=[_make_tool("read_file", new_schema)])

    await module._refresh_schemas_from_client(fake_client)

    assert module._schemas["read_file"] == new_schema


# ── anyOf: [T, null] parameter handling (SMCP-6) ────────────────────────────


def test_anyof_array_signature_annotated_as_list(optional_array_module) -> None:
    """py_type() must resolve anyOf:[array,null] to list so the synthesized
    signature advertises the correct type — not Any — to downstream LLMs."""
    module, _ = optional_array_module
    method = module._proxy_methods[0]
    sig = method.__signature__
    labels_param = sig.parameters["labels"]
    assert labels_param.annotation is list, (
        f"expected list annotation for anyOf:[array,null], got {labels_param.annotation}"
    )


@pytest.mark.asyncio
async def test_anyof_array_param_accepted(optional_array_module) -> None:
    """A list value for an anyOf:[array,null] param must pass _validate_arguments
    and be forwarded upstream — not raise _ProxyValidationError."""
    module, mock_cm = optional_array_module
    method = module._proxy_methods[0]
    result = await method(name="ticket", labels=["uuid1", "uuid2"])
    assert result == {"ok": True}
    mock_cm.call_tool.assert_awaited_once()


@pytest.mark.asyncio
async def test_anyof_array_param_omitted(optional_array_module) -> None:
    """Omitting an anyOf:[array,null] optional param (None default) must succeed —
    None is stripped before validation and the schema does not require it."""
    module, mock_cm = optional_array_module
    method = module._proxy_methods[0]
    result = await method(name="ticket")
    assert result == {"ok": True}
    mock_cm.call_tool.assert_awaited_once()


@pytest.mark.asyncio
async def test_anyof_array_param_string_rejected(optional_array_module) -> None:
    """A string value where the upstream schema requires an array must be
    rejected by _validate_arguments with _ProxyValidationError."""
    module, mock_cm = optional_array_module
    method = module._proxy_methods[0]
    with pytest.raises(_ProxyValidationError, match="schema validation"):
        await method(name="ticket", labels='["uuid1","uuid2"]')
    mock_cm.call_tool.assert_not_awaited()


# ── multi-branch unions in the PUBLISHED schema (SMCP-42 / vikunja#755) ──────
#
# These assert what a client is actually told, not what the synthesized signature
# says. That distinction is the whole bug: `_signature_from_schema` is not private
# to the proxy — FastMCP derives the advertised inputSchema from its annotations —
# so a test that only inspects the signature passes while every client still sees a
# narrowed schema. `test_anyof_array_signature_annotated_as_list` above is exactly
# that shape, and it passed against the bug these tests were written for.


async def _published_schema(module: McpProxyModule, tool_name: str) -> dict:
    """Return the inputSchema a real MCP client is served for *tool_name*.

    Registers the module's synthesized proxy methods on a FastMCP server the same
    way registry.py does (``child.tool(name=method.__name__)``) and reads the result
    back through an in-memory client — i.e. the published layer, end to end.
    """
    from fastmcp import Client as _RealClient
    from fastmcp import FastMCP

    server = FastMCP("published-schema-probe")
    for method in module._proxy_methods:
        server.tool(name=method.__name__)(method)
    async with _RealClient(server) as client:
        for tool in await client.list_tools():
            if tool.name == tool_name:
                return tool.inputSchema
    raise AssertionError(f"{tool_name!r} was not published")


def _union_module(agent_ctx, prop: dict):
    """Build a proxy over one tool whose single required param is *prop*."""
    schema = {"type": "object", "properties": {"task_id": prop}, "required": ["task_id"]}
    yield from _module_fixture(agent_ctx, [_make_tool("task_get", schema)])


@pytest.fixture
def union_int_str_module(agent_ctx):
    yield from _union_module(agent_ctx, {"anyOf": [{"type": "integer"}, {"type": "string"}]})


@pytest.fixture
def union_str_int_module(agent_ctx):
    yield from _union_module(agent_ctx, {"anyOf": [{"type": "string"}, {"type": "integer"}]})


@pytest.fixture
def union_type_list_module(agent_ctx):
    yield from _union_module(agent_ctx, {"type": ["integer", "string"]})


@pytest.fixture
def optional_string_module(agent_ctx):
    yield from _union_module(agent_ctx, {"anyOf": [{"type": "string"}, {"type": "null"}]})


@pytest.fixture
def unmappable_branch_module(agent_ctx):
    yield from _union_module(agent_ctx, {"anyOf": [{"type": "string"}, {"$ref": "#/$defs/Widget"}]})


def _branch_types(published: dict, param: str) -> list[str]:
    return [b.get("type") for b in published["properties"][param].get("anyOf", [])]


@pytest.mark.asyncio
async def test_published_schema_preserves_int_str_union(union_int_str_module) -> None:
    """The published schema for anyOf:[integer,string] must carry BOTH branches.

    This is vikunja#755 itself: 21 vikunja-mcp tools declare task_id as int | str, the
    proxy published `{"type": "integer"}`, and so every `#N` ticket reference was
    rejected at the client boundary before it could reach an upstream that would have
    resolved it.
    """
    module, _ = union_int_str_module
    published = await _published_schema(module, "task_get")
    assert _branch_types(published, "task_id") == ["integer", "string"], (
        f"published schema narrowed the union: {published['properties']['task_id']}"
    )


@pytest.mark.asyncio
async def test_published_union_is_branch_order_independent(union_str_int_module) -> None:
    """Reversing the upstream's branch order must not change what is published.

    The old collapse took non_null[0], so anyOf:[integer,string] narrowed to integer
    and anyOf:[string,integer] narrowed to string — which values an agent could pass
    depended on the order the upstream happened to emit. Both branches must survive
    either way round.
    """
    module, _ = union_str_int_module
    published = await _published_schema(module, "task_get")
    assert set(_branch_types(published, "task_id")) == {"string", "integer"}


@pytest.mark.asyncio
async def test_published_schema_preserves_type_list_union(union_type_list_module) -> None:
    """The `type: [integer, string]` spelling had the identical bug and the identical fix."""
    module, _ = union_type_list_module
    published = await _published_schema(module, "task_get")
    assert set(_branch_types(published, "task_id")) == {"string", "integer"}


@pytest.mark.asyncio
async def test_published_schema_optional_still_narrows_to_t(optional_string_module) -> None:
    """anyOf:[T, null] must keep publishing plain T — the union fix must not widen it.

    Exactly one non-null branch is Optional[T], not a union. Regression guard for the
    SMCP-6 behaviour above.
    """
    module, _ = optional_string_module
    published = await _published_schema(module, "task_get")
    assert published["properties"]["task_id"].get("type") == "string"
    assert "anyOf" not in published["properties"]["task_id"]


@pytest.mark.asyncio
async def test_published_schema_widens_rather_than_narrows_unmappable(
    unmappable_branch_module,
) -> None:
    """A branch with no expressible type must widen the property, never narrow it.

    anyOf:[{type: string}, {$ref: ...}] cannot be expressed as a Python annotation.
    Publishing `{"type": "string"}` would forbid every value the $ref branch allows —
    the same silent capability loss as the int | str task_id case above. Publishing no
    constraint is safe because
    _validate_arguments still checks the call against the full upstream schema.
    """
    module, _ = unmappable_branch_module
    published = await _published_schema(module, "task_get")
    task_id = published["properties"]["task_id"]
    assert task_id.get("type") != "string", (
        f"unmappable branch was dropped and the property narrowed: {task_id}"
    )


@pytest.mark.asyncio
async def test_union_param_accepts_both_branches_on_the_call_path(union_int_str_module) -> None:
    """Both branches of a published union must survive _validate_arguments too."""
    module, mock_cm = union_int_str_module
    method = module._proxy_methods[0]
    assert await method(task_id=836) == {"ok": True}
    assert await method(task_id="#753") == {"ok": True}
    assert mock_cm.call_tool.await_count == 2


@pytest.mark.asyncio
async def test_anyof_array_published_schema_is_array(optional_array_module) -> None:
    """Companion to test_anyof_array_signature_annotated_as_list at the published layer.

    That test asserts the annotation; its docstring says the point is what the tool
    "advertises ... to downstream LLMs". This asserts the advertised schema, so the
    stated intent is actually covered.
    """
    module, _ = optional_array_module
    published = await _published_schema(module, "create_item")
    assert published["properties"]["labels"].get("type") == "array"


# ── unmappable branch shapes must widen, never raise (SMCP-42 audit, LOW-1) ──


@pytest.fixture
def nested_type_list_module(agent_ctx):
    # An anyOf branch that is itself a `type: [...]` list — the two union spellings
    # nested. Valid JSON Schema; this raised TypeError before the audit fix.
    yield from _union_module(
        agent_ctx, {"anyOf": [{"type": "string"}, {"type": ["integer", "boolean"]}]}
    )


@pytest.fixture
def non_dict_branch_module(agent_ctx):
    yield from _union_module(agent_ctx, {"anyOf": ["not-a-dict", {"type": "string"}]})


@pytest.mark.asyncio
async def test_nested_type_list_branch_is_flattened_not_raised(nested_type_list_module) -> None:
    """`anyOf:[{type:string},{type:[integer,boolean]}]` publishes all three branches.

    The branch's own `type` is a list, which was passed straight into a dict lookup —
    an unhashable-type TypeError out of _signature_from_schema. `_discover_tools` has no
    per-tool try/except, so one tool with this shape aborted discovery for the entire
    module and denied every tool from that upstream (registry.py catches it and marks the
    module failed_init).

    Flattened rather than widened to Any: the flattened union is exactly what the upstream
    declared, so there is no reason to drop a constraint that can be expressed.
    """
    module, _ = nested_type_list_module
    published = await _published_schema(module, "task_get")
    assert set(_branch_types(published, "task_id")) == {"string", "integer", "boolean"}


def test_unmappable_branch_shapes_never_raise(agent_ctx) -> None:
    """No schema shape may raise out of _signature_from_schema — it must widen instead.

    Raising is worse than any narrowing: it takes out the whole module's discovery, not
    just the one parameter. Each shape below either resolves or falls back to Any.
    """
    shapes = {
        "nested type list": {"anyOf": [{"type": "string"}, {"type": ["integer", "boolean"]}]},
        "nested unmappable": {"anyOf": [{"type": "string"}, {"type": ["integer", "widget"]}]},
        "non-dict branch": {"anyOf": ["garbage", {"type": "string"}]},
        "type is a dict": {"type": {"weird": 1}},
        "type is an int": {"type": 7},
        "empty anyOf": {"anyOf": []},
        "all-null anyOf": {"anyOf": [{"type": "null"}]},
    }
    for label, prop in shapes.items():
        schema = {"type": "object", "properties": {"p": prop}, "required": ["p"]}
        sig, _ = McpProxyModule._signature_from_schema(schema)  # must not raise
        assert "p" in sig.parameters, label


def test_non_dict_branch_widens_instead_of_letting_a_sibling_narrow(
    non_dict_branch_module,
) -> None:
    """A malformed non-dict branch must not be filtered out, leaving a lone typed sibling.

    Same failure class as the $ref case: dropping a branch the mapping cannot read and
    then annotating whatever is left publishes a narrower schema than the upstream
    declared.

    Such a schema fails ``check_schema``, so since 1.24.0 discovery refuses the tool
    and the mapping is checked on ``_signature_from_schema`` directly.
    """
    module, _ = non_dict_branch_module
    assert module._proxy_methods == []
    assert module._refused_names == ["task_get"]
    schema = {
        "type": "object",
        "properties": {"task_id": {"anyOf": ["not-a-dict", {"type": "string"}]}},
        "required": ["task_id"],
    }
    sig, _ = McpProxyModule._signature_from_schema(schema)
    assert sig.parameters["task_id"].annotation is not str

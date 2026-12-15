"""Argument content filtering middleware for scoped-mcp.

Pattern-based blocking or alerting on tool argument values, with optional
base64 / URL decoding before matching to catch obfuscated payloads.

Manifest config:
    argument_filters:
      - name: "credential-leak"
        pattern: "(password|secret|api.?key|bearer)"
        fields: ["*"]                # which argument fields to inspect; "*" = all string values
        action: block                # or "warn"
        decode: [base64, url]        # decode before matching; optional
        case_insensitive: true

      - name: "path-traversal"
        pattern: "\\.\\./"
        fields: ["path", "file_path"]
        action: block

Behavior:
- ``block`` rejects the call and logs a warning to the audit stream.
- ``warn`` lets the call through but logs the same warning.
- Block rules are evaluated before warn rules; the chain short-circuits on
  the first block.
- Values are NEVER logged — only ``filter_name``, ``tool_name``, ``field_name``.

Hardening (security review pre-checks):
- Patterns are re.compile()'d once at construction so a malformed pattern
  fails the manifest at startup, not at first call. Patterns run on the whole
  value and on its decodings (decodings capped in total, fail closed, below); no
  cap bounds the raw value, and Python's stdlib ``re`` has no per-match timeout,
  so patterns must be linear. Operator-supplied patterns are trusted; review them.
- ``decode`` steps find encoded text anywhere in a value (``_decode``): base64 after a
  prefix or inside prose, line-wrapped or unpadded, and each step is applied to every
  earlier decoding, so their order does not matter. A value whose decodings exceed
  ``_decode.MAX_DECODED_BYTES`` cannot be fully scanned and counts as a match: a block
  rule blocks it (fail closed).
- ``fields`` name a parameter as the upstream tool declares it or as scoped-mcp exposes
  it. mcp_proxy rewrites upstream names that are not Python identifiers (``file-path``
  becomes ``file_path``, ``from`` becomes ``from_``); either form matches. A field that
  matches no parameter of any registered tool is warned about at startup.

Auto-registered when ``argument_filters`` is present in the manifest.
"""

from __future__ import annotations

import contextlib
import inspect
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import structlog

from ._decode import Unscannable, decode_candidates

logger = structlog.get_logger("audit")

Action = Literal["block", "warn"]
DecodeStep = Literal["base64", "urlsafe_base64", "url"]


@dataclass
class _CompiledRule:
    name: str
    pattern: re.Pattern[str]
    fields: list[str]  # ["*"] means all string fields
    action: Action
    decode: list[DecodeStep]


def _compile_rule(rule: dict[str, Any]) -> _CompiledRule:
    name = rule["name"]
    raw_pattern = rule["pattern"]
    flags = re.IGNORECASE if rule.get("case_insensitive") else 0
    try:
        compiled = re.compile(raw_pattern, flags)
    except re.error as e:
        raise ValueError(f"argument_filters[{name!r}].pattern is not a valid regex: {e}") from e
    fields = list(rule.get("fields", ["*"]))
    if not fields:
        raise ValueError(f"argument_filters[{name!r}].fields must not be empty")
    action = rule.get("action", "block")
    if action not in ("block", "warn"):
        raise ValueError(
            f"argument_filters[{name!r}].action must be 'block' or 'warn', got {action!r}"
        )
    decode = list(rule.get("decode", []))
    for step in decode:
        if step not in ("base64", "urlsafe_base64", "url"):
            raise ValueError(
                f"argument_filters[{name!r}].decode entry must be one of "
                f"('base64', 'urlsafe_base64', 'url'), got {step!r}"
            )
    return _CompiledRule(name=name, pattern=compiled, fields=fields, action=action, decode=decode)


def _candidate_strings(value: str, decode_steps: list[DecodeStep]) -> list[str]:
    """``[raw, *every decoding of raw]`` under the rule's steps, in any order.

    Raises ``Unscannable`` when the decodings are too large to scan.
    """
    return decode_candidates(value, decode_steps)


def _field_matches(names: tuple[str, ...], rule_fields: list[str]) -> bool:
    """True if the rule covers a parameter known by any of ``names``."""
    if "*" in rule_fields:
        return True
    return any(name in rule_fields for name in names)


def _iter_string_fields(kwargs: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (field_name, string_value) pairs for top-level string args only.

    IMPORTANT: Nested dicts and lists are NOT walked. A rule targeting field
    ``body`` will not match strings inside ``body: {"key": "sensitive-value"}``.
    This is intentional — filters target the argument surface declared by the
    upstream tool's inputSchema, not arbitrary nested content.

    ``response_filter`` recurses; the asymmetry is intentional but easy to
    misjudge (L-02). For tools with structured args that carry sensitive data,
    use HITL approval instead of block rules.
    """
    out: list[tuple[str, str]] = []
    for k, v in kwargs.items():
        if isinstance(v, str):
            out.append((k, v))
    return out


class ArgumentFilterMiddleware:
    """ToolCallMiddleware that pattern-matches against argument values.

    On a ``block`` match: raises ``ConfigError`` and logs a warning.
    On a ``warn`` match: logs a warning and lets the call through.

    Block rules are evaluated before warn rules across the rule list. Within a
    single rule, the first matching field short-circuits.

    **Scope:** Only top-level string arguments are inspected. Strings nested
    inside dict or list arguments are not walked (see ``_iter_string_fields``).
    This differs from ``ResponseFilterMiddleware``, which recurses. Operators
    must not assume these two have equivalent coverage depth.
    """

    def __init__(self, rules: list[dict[str, Any]], agent_id: str) -> None:
        compiled = [_compile_rule(r) for r in rules]
        self._rules = compiled
        # Stable partition: blocks first (preserving original order), then warns.
        self._block_rules = [r for r in compiled if r.action == "block"]
        self._warn_rules = [r for r in compiled if r.action == "warn"]
        self._agent_id = agent_id
        # {tool_name: {exposed parameter name: upstream name}}, for tools whose module
        # renamed parameters (mcp_proxy). Filled by register_tool().
        self._aliases: dict[str, dict[str, str]] = {}
        # Every parameter name, exposed and upstream, of every registered tool.
        self._known_params: set[str] = set()

    def register_tool(self, tool_name: str, method: Callable[..., Any]) -> None:
        """Record a registered tool's parameter names, and any upstream names behind them.

        The middleware sees arguments under the names the handler exposes. A module that
        exposes renamed parameters says so with ``_param_aliases`` (exposed -> upstream)
        on the method; mcp_proxy does. Called by the registry for every tool.
        """
        aliases = getattr(method, "_param_aliases", None) or {}
        if aliases:
            self._aliases[tool_name] = dict(aliases)
        self._known_params.update(aliases.values())
        with contextlib.suppress(TypeError, ValueError):
            self._known_params.update(inspect.signature(method).parameters)

    def warn_unmatched_fields(self, ops: Any) -> None:
        """Warn, once per rule and field, for a field that names no registered parameter.

        Such a rule never fires: usually a typo, or a name the upstream does not use.
        """
        for rule in self._rules:
            for field in rule.fields:
                if field != "*" and field not in self._known_params:
                    ops.warning(
                        "argument_filter_field_matches_no_parameter",
                        filter_name=rule.name,
                        field=field,
                        hint="the rule never inspects this field; check its spelling",
                    )

    def _scan(
        self, rule: _CompiledRule, tool_name: str, fields: list[tuple[str, str]]
    ) -> tuple[str, str] | None:
        """Return (field_name, candidate_label) of the first match or None.

        A value too large to scan is reported as a match, labelled ``unscannable``.
        """
        aliases = self._aliases.get(tool_name, {})
        for field_name, value in fields:
            names = (field_name, aliases[field_name]) if field_name in aliases else (field_name,)
            if not _field_matches(names, rule.fields):
                continue
            try:
                candidates = _candidate_strings(value, rule.decode)
            except Unscannable:
                return field_name, "unscannable"
            for idx, candidate in enumerate(candidates):
                if rule.pattern.search(candidate) is not None:
                    label = "raw" if idx == 0 else "decoded"
                    return field_name, label
        return None

    async def __call__(
        self,
        agent_ctx: Any,
        tool_name: str,
        kwargs: dict[str, Any],
        call_next: Callable[[], Any],
    ) -> Any:
        fields = _iter_string_fields(kwargs)
        if not fields:
            return await call_next()

        # Blocks first — short-circuit on the first hit so a downstream warn
        # cannot mask a block rejection in the audit log.
        for rule in self._block_rules:
            hit = self._scan(rule, tool_name, fields)
            if hit is not None:
                field_name, candidate_label = hit
                logger.warning(
                    "argument_filter_blocked",
                    agent_id=self._agent_id,
                    tool=tool_name,
                    filter_name=rule.name,
                    field_name=field_name,
                    matched_on=candidate_label,
                )
                from ..exceptions import ConfigError

                # Generic message — rule name and field are already in the
                # structured audit log written above. Including them in the
                # agent-facing message would let an agent enumerate filter
                # configuration via probe-and-observe (audit L3).
                raise ConfigError(f"tool call to {tool_name!r} blocked by argument filter policy")

        # Warns are advisory — log every hit but don't short-circuit.
        for rule in self._warn_rules:
            hit = self._scan(rule, tool_name, fields)
            if hit is not None:
                field_name, candidate_label = hit
                logger.warning(
                    "argument_filter_warning",
                    agent_id=self._agent_id,
                    tool=tool_name,
                    filter_name=rule.name,
                    field_name=field_name,
                    matched_on=candidate_label,
                )

        return await call_next()

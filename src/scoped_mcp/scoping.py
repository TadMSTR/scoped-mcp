"""Scoping strategies for resource isolation between agents.

Scope enforcement is the security boundary of scoped-mcp. Every tool call
must pass through enforce() (or an equivalent allowlist / validation check)
before any backend operation. Do not bypass it.

Invariant: every tool method in a ToolModule subclass must call
``self.scoping.enforce(value, self.agent_ctx)`` on each argument that
addresses a backend resource — or, for modules that scope via an allowlist
rather than a transformable value (e.g. Grafana datasource names, SMTP
recipients, ntfy topics), validate the argument against that allowlist
before issuing the backend call. The ``@audited`` decorator applied by the
registry provides logging; it does NOT enforce scope. See ``AGENTS.md`` for
the module-author enforcement checklist.

Two built-in strategies are provided: ``PrefixScope`` (file-per-agent path
enforcement) and ``NamespaceScope`` (key-prefix enforcement for shared stores).
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from pathlib import Path

from .exceptions import ScopeViolation
from .identity import AgentContext


class ScopeStrategy(ABC):
    """Base class for scoping strategies."""

    @abstractmethod
    def apply(self, value: str, agent_ctx: AgentContext) -> str:
        """Transform a value to its scoped equivalent."""

    @abstractmethod
    def enforce(self, value: str, agent_ctx: AgentContext) -> None:
        """Raise ScopeViolation if value is outside the agent's scope."""


class PrefixScope(ScopeStrategy):
    """Path/key prefix enforcement.

    Ensures all paths resolve under agents/{agent_id}/ relative to a
    configured base path. Defends against traversal attacks and symlink escapes.
    """

    def __init__(self, base_path: str) -> None:
        self._base = Path(base_path).resolve()

    def _agent_root(self, agent_ctx: AgentContext) -> Path:
        return self._base / "agents" / agent_ctx.agent_id

    def apply(self, value: str, agent_ctx: AgentContext) -> str:
        """Return the scoped path for a relative value."""
        return str(self._agent_root(agent_ctx) / value)

    def enforce(self, value: str, agent_ctx: AgentContext) -> None:
        """Raise ScopeViolation if the path escapes the agent's root.

        Callers that go on to touch the filesystem should use ``resolve_checked``
        and act on the path it returns, not on ``value``.
        """
        self.resolve_checked(value, agent_ctx)

    def resolve_checked(self, value: str, agent_ctx: AgentContext) -> Path:
        """Return the fully resolved path for ``value``, or raise ScopeViolation.

        ``os.path.realpath`` resolves every symlink in the existing prefix, dangling
        ones included, and collapses each ``..`` after the link before it is
        resolved, so a non-existent tail cannot hide one. The old walk reattached
        the tail to the deepest existing ancestor and checked it lexically, which
        the kernel does not (code review 80f5d7bd8533d688).

        The returned path is the one that was checked. Acting on the raw ``value``
        instead would let the kernel resolve ``..`` differently once a missing
        component has been created.
        """
        agent_root = self._agent_root(agent_ctx)
        resolved = Path(os.path.realpath(value))

        try:
            resolved.relative_to(agent_root)
        except ValueError:
            raise ScopeViolation(
                f"Path '{value}' is outside the agent scope for '{agent_ctx.agent_id}'. "
                f"Expected prefix: {agent_root}"
            ) from None

        # Defence in depth (audit finding M8): after realpath this should find
        # nothing, but it is cheap and it does not depend on realpath's semantics.
        # It walks the lexical path, so it only applies while that path stays under
        # the root. ``in/../../x`` with ``in`` a link deeper into the root leaves the
        # root lexically and resolves inside it; realpath above is what decides that.
        lexical = Path(os.path.abspath(value))
        if lexical.is_relative_to(agent_root):
            self._check_ancestor_symlinks(lexical, agent_root, value, agent_ctx)
        return resolved

    @staticmethod
    def _check_ancestor_symlinks(
        abs_target: Path, agent_root: Path, orig_value: str, agent_ctx: AgentContext
    ) -> None:
        """Walk each existing component of ``abs_target`` under ``agent_root``
        and raise if any component is a symlink whose target escapes
        ``agent_root``. A second check on operator-seeded symlinks: ``realpath``
        in ``resolve_checked`` already follows them, dangling ones included, but
        this walk still refuses a path that leaves ``agent_root`` through one link
        and comes back in through another, which ``realpath`` accepts.

        A target outside ``agent_root`` raises. It used to return silently
        (80f5d7bd8533d688).
        """
        try:
            relative = abs_target.relative_to(agent_root)
        except ValueError:
            raise ScopeViolation(
                f"Path '{orig_value}' is outside the agent scope for '{agent_ctx.agent_id}'. "
                f"Expected prefix: {agent_root}"
            ) from None

        current = agent_root
        for part in relative.parts:
            current = current / part
            if not current.is_symlink() and not current.exists():
                return
            if current.is_symlink():
                resolved = current.resolve()
                try:
                    resolved.relative_to(agent_root)
                except ValueError:
                    raise ScopeViolation(
                        f"Path '{orig_value}' crosses a symlink at '{current}' that "
                        f"escapes the agent scope for '{agent_ctx.agent_id}'."
                    ) from None


class NamespaceScope(ScopeStrategy):
    """Key-value namespace prefixing.

    Prepends {agent_id}: to every key, ensuring agents cannot collide
    in shared key-value stores (InfluxDB buckets, cache keys, etc.).
    """

    def apply(self, value: str, agent_ctx: AgentContext) -> str:
        """Return the namespaced key."""
        return f"{agent_ctx.agent_id}:{value}"

    def enforce(self, value: str, agent_ctx: AgentContext) -> None:
        """Raise ScopeViolation if the key does not carry the agent's namespace prefix."""
        prefix = f"{agent_ctx.agent_id}:"
        if not value.startswith(prefix):
            raise ScopeViolation(
                f"Key '{value}' is outside the agent namespace for '{agent_ctx.agent_id}'. "
                f"Expected prefix: {prefix}"
            )

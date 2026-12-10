"""Shared exception types for scoped-mcp."""


class ConfigError(Exception):
    """Raised when required configuration is missing or invalid."""


class CredentialError(Exception):
    """Raised when a required credential is missing or cannot be resolved."""


class ManifestError(Exception):
    """Raised when a manifest fails validation."""


class ScopeViolation(Exception):
    """Raised when a tool call attempts to access resources outside its scope."""


class UpstreamToolError(Exception):
    """Raised by mcp_proxy when an upstream tool returns an ``isError`` result.

    The upstream's message is kept in ``upstream_text``, not in the exception's ``str()``.
    ``@audited`` runs it through the response filter before anything reaches the agent;
    if this exception ever escaped without that, FastMCP would send only the generic text.
    """

    def __init__(self, upstream_text: str) -> None:
        super().__init__("upstream tool returned an error")
        self.upstream_text = upstream_text


class HitlRejectedError(Exception):
    """Raised when a tool call is rejected via HITL approval (explicit reject or timeout)."""

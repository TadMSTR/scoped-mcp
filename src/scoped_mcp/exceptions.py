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
    """Raised by mcp_proxy for upstream error text: an ``isError`` result, a JSON-RPC
    error response, or another client exception that may quote upstream data.

    The upstream's message is kept in ``upstream_text``, not in the exception's ``str()``.
    ``@audited`` runs it through the response filter before anything reaches the agent;
    if this exception ever escaped without that, FastMCP would send only the generic text.
    """

    def __init__(self, upstream_text: str) -> None:
        super().__init__("upstream tool returned an error")
        self.upstream_text = upstream_text


class UpstreamTimeout(Exception):
    """Raised by mcp_proxy when a proxied call exceeds the module's ``call_timeout``.

    The text is scoped-mcp's own (the registered tool name and the limit), so it reaches
    the agent as it is.
    """


class UpstreamUnavailable(ConnectionError):
    """Raised by mcp_proxy when its stdio upstream is down and could not be reconnected.

    Names the class of the reconnect failure only: that exception's text comes from the
    child process or the client library. A ConnectionError, so it stays on the transport
    path rather than being treated as upstream tool output.
    """


class HitlRejectedError(Exception):
    """Raised when a tool call is rejected via HITL approval (explicit reject or timeout)."""

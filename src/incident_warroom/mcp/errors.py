"""Typed MCP upstream transport and protocol error hierarchy."""

from incident_warroom.domain.errors import DomainPolicyError


class McpUpstreamError(Exception):
    """Base exception for upstream MCP server transport or protocol failures."""

    def __init__(
        self,
        server: str,
        message: str,
        *,
        retryable: bool,
        status_code: int | None = None,
    ) -> None:
        self.server = server
        self.retryable = retryable
        self.status_code = status_code
        super().__init__(f"[{server}] {message}")


class McpTimeoutError(McpUpstreamError):
    """Raised when an MCP server call exceeds its configured timeout."""

    def __init__(self, server: str, message: str = "Request timed out.") -> None:
        super().__init__(server, message, retryable=True)


class McpRateLimitError(McpUpstreamError):
    """Raised when an upstream MCP server responds with HTTP 429."""

    def __init__(self, server: str, message: str = "Rate limit exceeded (HTTP 429).") -> None:
        super().__init__(server, message, retryable=True, status_code=429)


class McpServerError(McpUpstreamError):
    """Raised when an upstream MCP server responds with a 5xx error."""

    def __init__(
        self,
        server: str,
        message: str = "Upstream server error (HTTP 500).",
        *,
        status_code: int = 500,
    ) -> None:
        super().__init__(server, message, retryable=True, status_code=status_code)


class McpClientError(McpUpstreamError):
    """Raised on non-retryable 4xx upstream errors (excluding HTTP 429)."""

    def __init__(
        self,
        server: str,
        message: str = "Upstream client error (HTTP 400).",
        *,
        status_code: int = 400,
    ) -> None:
        super().__init__(server, message, retryable=False, status_code=status_code)


class McpMalformedPayloadError(McpUpstreamError):
    """Raised when an upstream MCP server returns an unparseable or invalid payload."""

    def __init__(self, server: str, message: str = "Malformed response payload.") -> None:
        super().__init__(server, message, retryable=False)


class McpToolError(McpUpstreamError):
    """Raised when an MCP server responds cleanly with a tool-level error (`is_error=True`)."""

    def __init__(
        self,
        server: str,
        message: str = "Remote MCP tool returned an error.",
    ) -> None:
        super().__init__(server, message, retryable=False)


class McpToolDiscoveryError(McpUpstreamError):
    """Raised when no suitable read-only tools can be discovered from configured MCP servers."""

    def __init__(self, server: str, message: str = "No usable read-only MCP tools found.") -> None:
        super().__init__(server, message, retryable=False)


def is_retryable_error(exc: BaseException) -> bool:
    """Return whether `exc` is safe to retry (timeouts, HTTP 429, 5xx)."""
    if isinstance(exc, DomainPolicyError):
        return False
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, McpUpstreamError):
        return exc.retryable
    return False

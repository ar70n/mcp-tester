"""Protocol constants and references to the MCP specification.

The *current* MCP revision (verified 2026-11-25 on
https://modelcontextprotocol.io/specification, which redirects to it) is
``2026-07-28``. It is stateless: there is no ``initialize`` handshake and no
``ping``; every request carries its protocol version and client capabilities
in ``params._meta`` and servers MUST implement ``server/discover``.

Servers written against the previous revision (``2025-11-25`` and earlier)
are called *legacy* by the spec itself; many real-world servers still are.
The tester speaks both eras and every check declares which era(s) it applies
to and which section it verifies.
"""

from __future__ import annotations

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
KNOWN_LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
KNOWN_VERSIONS = [MODERN_VERSION, *KNOWN_LEGACY_VERSIONS]
BOGUS_VERSION = "1900-01-01"  # the example the spec itself uses

# JSON-RPC 2.0 standard codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# MCP-defined codes (2026-07-28, basic/index#error-codes)
HEADER_MISMATCH = -32020
MISSING_REQUIRED_CLIENT_CAPABILITY = -32021
UNSUPPORTED_PROTOCOL_VERSION = -32022
LEGACY_RESOURCE_NOT_FOUND = -32002
MODERN_RECOGNIZED_ERRORS = {
    HEADER_MISMATCH,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    UNSUPPORTED_PROTOCOL_VERSION,
}

META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"

JSONRPC_SPEC = "https://www.jsonrpc.org/specification"
_BASE = "https://modelcontextprotocol.io/specification"


def url(section: str, version: str = MODERN_VERSION) -> str:
    """Build a link to a section of the spec, e.g. ``url('basic/index#_meta')``."""
    return f"{_BASE}/{version}/{section}"


def legacy_url(section: str) -> str:
    return url(section, LEGACY_VERSION)

"""Spec references used by several checks (section, link, level, text)."""

from .. import spec
from ..report.model import SpecRef

J = spec.JSONRPC_SPEC

JSONRPC_RESPONSE = SpecRef("JSON-RPC 2.0 §5 Response object", J + "#response_object", "MUST",
                           "When a rpc call is made, the Server MUST reply with a Response, except for in the "
                           "case of Notifications. [...] If there was an error in detecting the id in the Request "
                           "object (e.g. Parse error/Invalid Request), it MUST be Null.")
JSONRPC_ERRORS = SpecRef("JSON-RPC 2.0 §5.1 Error object", J + "#error_object", "-",
                         "-32700 Parse error: Invalid JSON was received by the server. -32600 Invalid Request: The "
                         "JSON sent is not a valid Request object. -32601 Method not found. -32602 Invalid params.")
JSONRPC_NOTIFICATION = SpecRef("JSON-RPC 2.0 §4.1 Notification", J + "#notification", "MUST NOT",
                               "The Server MUST NOT reply to a Notification.")
MCP_NOTIFICATIONS = SpecRef("2026-07-28 basic/index#notifications", spec.url("basic/index#notifications"),
                            "MUST NOT", "Notifications [...] The receiver MUST NOT send a response.")
MCP_RESPONSES = SpecRef("2026-07-28 basic/index#responses", spec.url("basic/index#responses"), "MUST",
                        "Result responses MUST include the same ID as the request they correspond to. "
                        "Error responses MUST include the same ID as the request they correspond to (except "
                        "in error cases where the ID could not be read due to a malformed request).")
MCP_REQUEST_IDS = SpecRef("2026-07-28 basic/index#requests", spec.url("basic/index#requests"), "MUST",
                          "Requests MUST include a string or integer ID. Unlike base JSON-RPC, the ID MUST NOT "
                          "be null.")
MCP_RESULT_TYPE = SpecRef("2026-07-28 basic/index#resulttype", spec.url("basic/index#resulttype"), "MUST",
                          "The result MUST include a resultType field to indicate the type of the result.")
MCP_META_REQUIRED = SpecRef("2026-07-28 basic/index#_meta", spec.url("basic/index#_meta"), "MUST",
                            "A request missing any required field [io.modelcontextprotocol/protocolVersion, "
                            "io.modelcontextprotocol/clientCapabilities] is malformed; the server MUST reject it "
                            "with JSON-RPC error code -32602 (Invalid params).")
MCP_SERVER_INFO = SpecRef("2026-07-28 basic/index#_meta (per-response fields)", spec.url("basic/index#_meta"),
                          "SHOULD", "Servers SHOULD include io.modelcontextprotocol/serverInfo in every result's "
                          "_meta, unless specifically configured not to do so.")
MCP_VERSION_NEGOTIATION = SpecRef("2026-07-28 basic/versioning#protocol-version-negotiation",
                                  spec.url("basic/versioning#protocol-version-negotiation"), "MUST",
                                  "If the server does not implement the requested version [...] it MUST respond "
                                  "with an UnsupportedProtocolVersionError listing the versions it does support "
                                  "(code -32022, data.supported, data.requested).")
MCP_DISCOVER = SpecRef("2026-07-28 server/discover", spec.url("server/discover"), "MUST",
                       "server/discover lets a client query a server's supported protocol versions, "
                       "capabilities, and identity. Servers MUST implement it.")
MCP_CACHING = SpecRef("2026-07-28 server/utilities/caching", spec.url("server/utilities/caching"), "MUST",
                      "Servers MUST include caching hints [ttlMs, cacheScope] on results with resultType "
                      "\"complete\" returned by server/discover, tools/list, prompts/list, resources/list, "
                      "resources/templates/list, resources/read. Servers MUST provide a ttlMs value that is >= 0.")
MCP_INITIALIZE_MODERN_ONLY = SpecRef("2026-07-28 basic/versioning#backward-compatibility",
                                     spec.url("basic/versioning#backward-compatibility-with-initialization-based-versions"),
                                     "SHOULD", "A server that supports only modern versions SHOULD name the protocol "
                                     "versions it supports in any error it returns to an initialize request.")
STDIO_FRAMING = SpecRef("2026-07-28 basic/transports/stdio", spec.url("basic/transports/stdio"), "MUST",
                        "Each message is a single JSON-RPC request, notification, or response. Messages are "
                        "delimited by newlines.")
STDIO_SHUTDOWN = SpecRef("2026-07-28 basic/transports/stdio#shutdown", spec.url("basic/transports/stdio#shutdown"),
                         "SHOULD", "Servers SHOULD exit promptly when their standard input is closed or reads "
                         "return end-of-file.")
PAGINATION = SpecRef("2026-07-28 server/utilities/pagination#error-handling",
                     spec.url("server/utilities/pagination#error-handling"), "SHOULD",
                     "Invalid cursors SHOULD result in an error with code -32602 (Invalid params). Servers SHOULD "
                     "provide stable cursors and handle invalid cursors gracefully.")
TOOLS_ERRORS = SpecRef("2026-07-28 server/tools#error-handling", spec.url("server/tools#error-handling"), "-",
                       "Protocol Errors (unknown tool, malformed requests that fail to satisfy the CallToolRequest "
                       "schema, server errors) are returned as standard JSON-RPC errors [example: -32602]. Tool "
                       "Execution Errors (API failures, input validation errors, business logic errors) are "
                       "reported in tool results with isError: true.")
TOOLS_VALIDATE_INPUT = SpecRef("2026-07-28 server/tools#security-considerations",
                               spec.url("server/tools#security-considerations"), "MUST",
                               "Servers MUST: Validate all tool inputs [...]")
TOOLS_OUTPUT_SCHEMA = SpecRef("2026-07-28 server/tools#output-schema", spec.url("server/tools#output-schema"), "MUST",
                              "If an output schema is provided: Servers MUST provide structured results that "
                              "conform to this schema.")
TOOLS_INPUT_SCHEMA = SpecRef("2026-07-28 server/tools#tool", spec.url("server/tools#tool"), "MUST",
                             "inputSchema: JSON Schema defining expected parameters [...] MUST be a valid JSON "
                             "Schema object (not null). Schemas MUST be valid according to their declared or "
                             "default dialect (basic/index#schema-validation).")
TOOLS_NAMES = SpecRef("2026-07-28 server/tools#tool-names", spec.url("server/tools#tool-names"), "SHOULD",
                      "Tool names SHOULD be between 1 and 128 characters; SHOULD only contain A-Z, a-z, 0-9, _, -, "
                      "and .; SHOULD be unique within a server.")
TOOLS_ORDER = SpecRef("2026-07-28 server/tools#capabilities", spec.url("server/tools#capabilities"), "SHOULD",
                      "Servers SHOULD return tools in a deterministic order.")
RESOURCES_ERRORS = SpecRef("2026-07-28 server/resources#error-handling", spec.url("server/resources#error-handling"),
                           "MUST", "If the requested resource does not exist, servers MUST return a JSON-RPC error "
                           "with code -32602 (Invalid Params). Servers MUST NOT return an empty contents array for "
                           "a non-existent resource.")
LEGACY_RESOURCES_ERRORS = SpecRef("2025-11-25 server/resources#error-handling",
                                  spec.legacy_url("server/resources#error-handling"), "SHOULD",
                                  "Servers SHOULD return standard JSON-RPC errors for common failure cases: "
                                  "Resource not found: -32002.")
PROMPTS_ERRORS = SpecRef("2026-07-28 server/prompts#error-handling", spec.url("server/prompts#error-handling"),
                         "SHOULD", "Servers SHOULD return standard JSON-RPC errors for common failure cases: "
                         "Invalid prompt name: -32602; Missing required arguments: -32602.")
CANCELLATION = SpecRef("2026-07-28 basic/patterns/cancellation#behavior-requirements",
                       spec.url("basic/patterns/cancellation#behavior-requirements"), "SHOULD",
                       "Invalid cancellation notifications SHOULD be ignored (unknown request IDs, already "
                       "completed requests, malformed notifications).")
CROSS_CLIENT_CANCELLATION = SpecRef(
    "2026-07-28 basic/patterns/cancellation#behavior-requirements",
    spec.url("basic/patterns/cancellation#behavior-requirements"), "SHOULD",
    "Cancellation notifications MUST only reference requests that were previously issued by the client; servers "
    "MAY ignore cancellation notifications if the referenced request is unknown [so one client's notification "
    "names no request of another client, and must not cancel it].")
INTERMEDIARY_CANCELLATION = SpecRef(
    "2026-07-28 basic/patterns/cancellation#behavior-requirements (+ #transport-specific-cancellation)",
    spec.url("basic/patterns/cancellation#behavior-requirements"), "SHOULD",
    "Servers receiving cancellation notifications SHOULD: stop processing the cancelled request; free associated "
    "resources. [An intermediary stops processing by cancelling the request it made on the client's behalf, the way "
    "the backend's transport defines it:] stdio: the client MUST send a notifications/cancelled notification "
    "referencing the request ID. Streamable HTTP: closing the SSE response stream is the cancellation signal.")
CANCEL_REFERENCES_ISSUED = SpecRef(
    "2026-07-28 basic/patterns/cancellation#behavior-requirements",
    spec.url("basic/patterns/cancellation#behavior-requirements"), "MUST",
    "Cancellation notifications MUST only reference requests that: were previously issued by the client; are "
    "believed to still be in-progress. (2025-11-25: 'previously issued in the same direction'.) [A proxy that "
    "forwards the client's notification unchanged names an id it never issued to the backend.]")
HTTP_CANCEL_BY_CLOSING = SpecRef(
    "2026-07-28 basic/patterns/cancellation#transport-specific-cancellation",
    spec.url("basic/patterns/cancellation#transport-specific-cancellation"), "SHOULD",
    "Streamable HTTP: Closing the SSE response stream is the cancellation signal. The server MUST treat a client "
    "disconnect as cancellation of that request. No notifications/cancelled message is required or expected.")
LEGACY_HTTP_CANCEL = SpecRef(
    "2025-11-25 basic/transports#sending-messages-to-the-server", spec.legacy_url("basic/transports"), "SHOULD",
    "Disconnection SHOULD NOT be interpreted as the client cancelling its request. To cancel, the client SHOULD "
    "explicitly send an MCP CancelledNotification.")
STDIO_CANCELLATION = SpecRef("2026-07-28 basic/transports/stdio#cancellation",
                             spec.url("basic/transports/stdio#cancellation"), "MUST NOT",
                             "Servers SHOULD stop work on a cancelled request as soon as practical and MUST NOT "
                             "send any further messages for it.")
STATELESS = SpecRef("2026-07-28 basic/index#statelessness", spec.url("basic/index#statelessness"), "SHOULD",
                    "Servers SHOULD be prepared to handle requests associated with multiple tasks, threads, or "
                    "conversations; clients may interleave unrelated requests on the same transport.")
LEGACY_LIFECYCLE = SpecRef("2025-11-25 basic/lifecycle#initialization", spec.legacy_url("basic/lifecycle#initialization"),
                           "MUST", "The server MUST respond with its own capabilities and information "
                           "(protocolVersion, capabilities, serverInfo).")
LEGACY_VERSION_NEGOTIATION = SpecRef("2025-11-25 basic/lifecycle#version-negotiation",
                                     spec.legacy_url("basic/lifecycle#version-negotiation"), "MUST",
                                     "If the server supports the requested protocol version, it MUST respond with the "
                                     "same version. Otherwise, the server MUST respond with another protocol version "
                                     "it supports.")
LEGACY_PING = SpecRef("2025-11-25 basic/utilities/ping", spec.legacy_url("basic/utilities/ping"), "MUST",
                      "The receiver MUST respond promptly with an empty response.")
LEGACY_FIRST = SpecRef("2025-11-25 basic/lifecycle#initialization", spec.legacy_url("basic/lifecycle#initialization"),
                       "MUST", "The initialization phase MUST be the first interaction between client and server.")
SCHEMA_SHAPE = "official MCP JSON Schema ({version}), #/$defs/{definition}"

# ------------------------------------------------------------ Streamable HTTP
_H = "basic/transports/streamable-http"
_HL = "basic/transports#streamable-http"
HTTP_REQUEST_RESPONSE = SpecRef(
    "2026-07-28 basic/transports/streamable-http#sending-messages", spec.url(_H + "#sending-messages"), "MUST",
    "If the body is a JSON-RPC request, the server MUST return either Content-Type: application/json (a single JSON "
    "object) or Content-Type: text/event-stream (an SSE response stream) [carrying the response to that request].")
HTTP_NOTIFICATION_202 = SpecRef(
    "2026-07-28 basic/transports/streamable-http#sending-messages", spec.url(_H + "#sending-messages"), "MUST",
    "If the body is a JSON-RPC notification: if the server accepts it, the server MUST return HTTP status code "
    "202 Accepted with no body; if it cannot accept it, it MUST return an HTTP error status code (e.g., 400).")
HTTP_NO_SERVER_REQUESTS = SpecRef(
    "2026-07-28 basic/transports/streamable-http#receiving-messages", spec.url(_H + "#receiving-messages"),
    "MUST NOT", "The server MUST NOT send independent JSON-RPC requests on this stream.")
HTTP_MESSAGES = SpecRef(
    "2026-07-28 basic/index#messages", spec.url("basic/index#messages"), "MUST",
    "All messages between MCP clients and servers MUST follow the JSON-RPC 2.0 specification [every JSON body and "
    "every SSE data field carries one well-formed JSON-RPC message].")
HTTP_SSE = SpecRef(
    "SSE (WHATWG HTML §9.2) / 2026-07-28 streamable-http#receiving-messages",
    "https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation", "-",
    "An SSE stream is a sequence of events made of field lines and terminated by a blank line; clients drop an "
    "unterminated last event.")
HTTP_NO_5XX = SpecRef(
    "Robustness (HTTP 5xx)", spec.url(_H + "#sending-messages"), "-",
    "A 5xx answer reveals an unhandled server error for a client-controlled input; protocol errors are expected "
    "as JSON-RPC errors (400/404 where the spec says so).")
HTTP_VERSION_HEADER = SpecRef(
    "2026-07-28 basic/transports/streamable-http#protocol-version-header", spec.url(_H + "#protocol-version-header"),
    "MUST", "The header value MUST match the io.modelcontextprotocol/protocolVersion field carried in the request "
    "body's _meta. If the values do not match, the server MUST reject the request with 400 Bad Request and a "
    "HeaderMismatch JSON-RPC error.")
HTTP_UNSUPPORTED_VERSION = SpecRef(
    "2026-07-28 basic/transports/streamable-http#protocol-version-header", spec.url(_H + "#protocol-version-header"),
    "MUST", "If the server does not implement the requested protocol version, it MUST respond with 400 Bad Request "
    "and an UnsupportedProtocolVersionError listing its supported versions.")
HTTP_METHOD_NOT_FOUND = SpecRef(
    "2026-07-28 basic/transports/streamable-http#protocol-version-header", spec.url(_H + "#protocol-version-header"),
    "MUST", "If the server does not implement the requested RPC method, it MUST respond with 404 Not Found and a "
    "JSON-RPC error with code -32601 (Method not found).")
HTTP_SERVER_VALIDATION = SpecRef(
    "2026-07-28 basic/transports/streamable-http#server-validation", spec.url(_H + "#server-validation"), "MUST",
    "Servers that process the request body MUST reject requests where the values specified in the headers do not "
    "match the corresponding values in the request body [or a required standard header (MCP-Protocol-Version, "
    "Mcp-Method, Mcp-Name) is missing] with HTTP 400 and JSON-RPC error -32020 (HeaderMismatch).")
HTTP_BASE64 = SpecRef(
    "2026-07-28 basic/transports/streamable-http#value-encoding", spec.url(_H + "#value-encoding"), "MUST",
    "Servers MUST decode an encoded Mcp-Name or Mcp-Param-{Name} value before comparing it to the corresponding "
    "request body value during Server Validation.")
HTTP_ORIGIN = SpecRef(
    "2026-07-28 basic/transports/streamable-http#security-and-endpoint", spec.url(_H + "#security-%26-endpoint"),
    "MUST", "Servers MUST validate the Origin header on all incoming connections to prevent DNS rebinding attacks. "
    "If the Origin header is present and invalid, servers MUST respond with HTTP 403 Forbidden.")
HTTP_OLD_TRAFFIC = SpecRef(
    "2026-07-28 basic/transports/streamable-http#earlier-streamable-http-revisions",
    spec.url(_H + "#earlier-streamable-http-revisions"), "SHOULD",
    "A server that supports only this revision SHOULD respond to HTTP GET or DELETE with 405 Method Not Allowed, "
    "and ignore an Mcp-Session-Id header (do not mint or echo session IDs).")
HTTP_LEGACY_GET = SpecRef(
    "2025-11-25 basic/transports#listening-for-messages-from-the-server",
    spec.legacy_url(_HL.replace("#streamable-http", "#listening-for-messages-from-the-server")), "MUST",
    "The server MUST either return Content-Type: text/event-stream in response to this HTTP GET, or else return "
    "HTTP 405 Method Not Allowed.")
HTTP_LEGACY_SESSION = SpecRef(
    "2025-11-25 basic/transports#session-management", spec.legacy_url("basic/transports#session-management"),
    "MUST", "Servers that require a session ID SHOULD respond to requests without an MCP-Session-Id header (other "
    "than initialization) with HTTP 400 Bad Request. The server MAY terminate the session at any time, after which "
    "it MUST respond to requests containing that session ID with HTTP 404 Not Found.")
HTTP_LEGACY_VERSION_HEADER = SpecRef(
    "2025-11-25 basic/transports#protocol-version-header", spec.legacy_url("basic/transports#protocol-version-header"),
    "MUST", "If the server receives a request with an invalid or unsupported MCP-Protocol-Version, it MUST respond "
    "with 400 Bad Request.")
HTTP_SINGLE_MESSAGE = SpecRef(
    "2026-07-28 basic/transports/streamable-http#sending-messages", spec.url(_H + "#sending-messages"), "MUST",
    "The body of the HTTP POST MUST be a single JSON-RPC request or notification [malformed bodies, batches and "
    "responses are client errors: a 4xx with a JSON-RPC error, never a 5xx or a hang].")
HTTP_CANCELLATION = SpecRef(
    "2026-07-28 basic/transports/streamable-http#cancellation", spec.url(_H + "#cancellation"), "MUST",
    "Closing the SSE response stream MUST be treated by the server as cancellation of that request. The server "
    "SHOULD stop work on the cancelled request as soon as practical and MUST NOT send any further messages for it.")
_RESUME = "basic/transports#resumability-and-redelivery"
RESUMABILITY = SpecRef(
    "2025-11-25 " + _RESUME, spec.legacy_url(_RESUME), "MAY",
    "If the client wishes to resume after a disconnection, it SHOULD issue an HTTP GET to the MCP endpoint, and "
    "include the Last-Event-ID header to indicate the last event ID it received. The server MAY use this header to "
    "replay messages that would have been sent after the last event ID, on the stream that was disconnected, and to "
    "resume the stream from that point. [Optional: a server that does resume must deliver what follows that id "
    "exactly once, the response to the request included.]")
RESUME_EVENT_IDS = SpecRef(
    "2025-11-25 " + _RESUME, spec.legacy_url(_RESUME), "MUST",
    "Servers MAY attach an id field to their SSE events. If present, the ID MUST be globally unique across all "
    "streams within that session, or all streams with that specific client, if session management is not in use.")
POST_STREAM_RELATED = SpecRef(
    "2025-11-25 basic/transports#sending-messages-to-the-server", spec.legacy_url("basic/transports"), "SHOULD",
    "The server MAY send JSON-RPC requests and notifications before sending the JSON-RPC response. These messages "
    "SHOULD relate to the originating client request. [...] Disconnection SHOULD NOT be interpreted as the client "
    "cancelling its request. [...] To avoid message loss due to disconnection, the server MAY make the stream "
    "resumable.")
RESUME_SAME_STREAM = SpecRef(
    "2025-11-25 " + _RESUME, spec.legacy_url(_RESUME), "MUST NOT",
    "The server MAY use this header to replay messages that would have been sent after the last event ID, on the "
    "stream that was disconnected [...]. The server MUST NOT replay messages that would have been delivered on a "
    "different stream.")

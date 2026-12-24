[← README](../README.md)

# Reconnection and resumability

Under 2025-11-25 an SSE stream may break at any time, and a server *may* make
it resumable: each SSE event gets an `id`, and a client that lost the
connection sends a GET with `Last-Event-ID` to get the rest of that stream.
The `resume.*` checks cut a stream on purpose (closing the TCP connection of a
slow tool call right after an event with an id) and resume it.

| Check | A server that resumes must... |
|---|---|
| `resume.replay-after-last-event-id` | deliver the rest of the stream exactly once: nothing from before the cut, no gap compared with an uninterrupted control call, and a response that does not turn into an error (a disconnection is not a cancellation). |
| `resume.no-cross-stream-replay` | never replay messages of another stream of the session (MUST NOT). |
| `resume.no-reroute-while-broken` | keep what a call sends while its stream is broken for that stream, instead of sending it on another live stream (SHOULD). |
| `resume.no-cross-session-replay` | never replay messages of another session, even for a request with the same id (MUST NOT; a data leak between clients). |
| `resume.event-id-unique` | give every event of the session its own id (MUST). |
| `resume.session-terminated-404` | answer 404 to a resumption on a session ended with DELETE (MUST). |

Good to know:

- Resumption is optional. A server without event ids, one that answers the
  GET with 405, or one that opens a new stream and replays nothing is
  **skipped with a note, never failed**. Only a server that resumes, and does
  it wrong, gets a finding.
- Servers that close the connection after an event and expect the client to
  reconnect (the 2025-11-25 "polling" pattern, with a `retry` delay) are
  followed the same way.
- These checks run in the legacy era only: 2026-07-28 dropped the mechanism
  (no GET, no sessions, no `Last-Event-ID`; a closed stream is a
  cancellation). What a modern-only server must answer to GET and DELETE is
  checked by `http.old-traffic`.
- They need a slow tool that keeps a stream open for a few seconds
  (auto-detected, or `--slow-tool`).

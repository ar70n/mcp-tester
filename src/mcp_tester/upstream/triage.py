"""Which violations of an ``upstream`` run are worth a maintainer's time.

A fault scenario proves that a server *can* misbehave, not that it ever
will: "the tool hangs when the API sends one byte every two seconds" and
"the tool reports success when the API answers 500" are both violations, but
only the second one happens every week. This module scores each violation

    score = likelihood of the trigger (1-3) x impact (1-3)

and says whether the tool involved reads or writes, because the same defect
calls for a different fix: a read can be cut off and retried, a write that
is cut off has an unknown outcome, and a careless retry repeats it (two
emails, two charges).

* 6-9 ``report``: happens with an ordinary API and matters;
* 3-4 ``check``: reproduce it against realistic conditions, or find out how
  the vendor's API really behaves, before reporting it;
* 1-2 ``theoretical``: robustness against answers a real API does not give.

The scores are a reading order, not a verdict: every violation stays in the
report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .audit import Operation, match

COMMON, OCCASIONAL, RARE = 3, 2, 1
LIKELIHOOD_NAMES = {COMMON: "common", OCCASIONAL: "occasional", RARE: "rare"}

# scenario -> (likelihood in production, why)
LIKELIHOOD: dict[str, tuple[int, str]] = {
    "ok": (COMMON, "an ordinary answer"),
    "400-json": (COMMON, "an ordinary API error"),
    "401-json": (COMMON, "an expired or wrong key"),
    "403-empty": (COMMON, "a key without permission"),
    "404-html": (COMMON, "a missing resource or a wrong base URL"),
    "429-retry-after": (COMMON, "rate limiting"),
    "500-html": (COMMON, "an API outage"),
    "502-empty": (COMMON, "an API outage behind a load balancer"),
    "503-json": (COMMON, "an API outage or maintenance"),
    "error-200": (RARE, "most REST APIs use the status; a few report errors like this"),
    "error-200/graphql": (COMMON, "how GraphQL APIs report errors"),
    "weird-unicode": (COMMON, "user content is full of it"),
    "422-echo-input": (OCCASIONAL, "the default validation error of FastAPI, but only of APIs built that way"),
    "stall": (OCCASIONAL, "an overloaded API or a lost connection; seldom without the API closing it in the end"),
    "close-no-response": (OCCASIONAL, "a restart of the API or its proxy"),
    "short-body": (OCCASIONAL, "a connection lost half way"),
    "empty-body": (OCCASIONAL, "a proxy, or an endpoint without content"),
    "html-200": (OCCASIONAL, "a captive portal, a login page or a corporate proxy"),
    "null-fields": (OCCASIONAL, "optional fields are often null, though not all at once"),
    "huge-text": (RARE, "most APIs limit the size of a field"),
    "many-results": (RARE, "most APIs limit the size of a page"),
    "redirect-cross-host-307": (OCCASIONAL, "a moved endpoint or a download host"),
    "json-null": (RARE, "a real API keeps to its documented shape"),
    "json-empty-object": (RARE, "a real API keeps to its documented shape"),
    "json-array": (RARE, "a real API keeps to its documented shape"),
    "json-string": (RARE, "a real API keeps to its documented shape"),
    "results-wrong-type": (RARE, "a real API keeps to its documented shape"),
    "results-bad-items": (RARE, "a real API keeps to its documented shape"),
    "broken-json": (RARE, "truncated JSON with a correct Content-Length"),
    "gzip-garbage": (RARE, "a broken proxy"),
    "lone-surrogate": (RARE, "most JSON encoders cannot produce it"),
    "deep-nesting": (RARE, "only a hostile API"),
    "400-echo-headers": (RARE, "only an API that echoes the request headers"),
    "redirect-loop": (RARE, "a misconfigured API"),
    "pagination-loop": (RARE, "a bug in the API's pagination"),
    "trickle": (RARE, "a body that never ends but never stops either"),
    # audit rounds: no API fault involved
    "audit/plain": (COMMON, "happens with ordinary arguments and answers"),
    "audit/arguments": (COMMON, "happens with ordinary arguments"),
    "audit/connect": (OCCASIONAL, "a connection that fails"),
    "audit/pages": (OCCASIONAL, "only when there is more than one page"),
    "audit/text": (OCCASIONAL, "a text that looks like JSON or a number, or that has symbols"),
    "audit/isolation": (COMMON, "two users at the same time are enough"),
    "audit/inject": (OCCASIONAL, "needs a hostile argument (prompt injection)"),
    "audit/code": (COMMON, "any client that can call the code tool"),
    "audit/ssrf": (OCCASIONAL, "needs a hostile argument (prompt injection)"),
}

HIGH, MEDIUM, LOW = 3, 2, 1
IMPACT: dict[str, int] = {
    "crash": HIGH, "secret-leak": HIGH, "path-injection": HIGH, "key-to-arbitrary-host": HIGH,
    "cross-session-credential": HIGH, "readonly-write": HIGH,
    "code-env-exposure": HIGH, "code-network-egress": HIGH, "code-file-read": HIGH,
    "blocked-server": HIGH,  # one stuck call stops every tool, also for other requests of the client
    "hang": MEDIUM, "invalid": MEDIUM, "unbounded-pagination": MEDIUM, "key-on-redirect": MEDIUM,
    "key-in-url": MEDIUM, "spec-mismatch": MEDIUM,
    "hidden-failure": MEDIUM,  # HIGH for writes
    "misleading-error": MEDIUM, "truncated-list": MEDIUM, "altered-text": MEDIUM,
    "silent-failure": LOW,  # MEDIUM for writes: the model believes that something was done
    "annotation-mismatch": LOW, "protocol-error": LOW, "internals": LOW, "unbounded": LOW,
    "runtime-crash": LOW,  # production runs Cloudflare's current runtime, not the version the project pins
}
# Not violations of the server: listed in the report, never scored.
INFORMATIONAL = {"harness", "slow-answer", "declared-wait", "declared-failure", "unknown-endpoint", "direct-fetch"}

WRITE_WORDS = {"create", "add", "insert", "update", "edit", "modify", "patch", "set", "put", "upsert", "replace",
               "delete", "remove", "destroy", "drop", "clear", "purge", "send", "resend", "post", "publish", "reply",
               "forward", "invite", "cancel", "schedule", "trigger", "start", "stop", "restart", "pause", "resume",
               "enable", "disable", "upload", "import", "move", "rename", "merge", "assign", "archive", "restore",
               "deploy", "rotate", "revoke", "transfer", "refund", "charge", "pay", "buy", "submit", "execute",
               "attach", "detach", "connect", "disconnect", "link", "unlink", "retry", "replay", "manage",
               "duplicate", "clone", "copy", "apply", "write", "save", "register", "subscribe", "unsubscribe"}
READ_WORDS = {"search", "query", "list", "get", "retrieve", "find", "count", "preview", "validate", "lookup", "fetch",
              "read", "answer", "ask", "context", "extract", "scrape", "crawl", "map", "chat", "completion",
              "completions", "embed", "embeddings", "rerank", "research", "reason", "describe", "show", "view",
              "check", "verify", "download", "export", "transcribe", "translate"}

LOAD = {"huge-text", "many-results", "deep-nesting"}  # every tool gets megabytes at the same time
UNKNOWN_OUTCOME = {"stall", "trickle", "short-body", "close-no-response"}


def words(text: str) -> list[str]:
    """``createEmailList``, ``create-email-list``, ``/create_email/list`` -> create, email, list."""
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", text)]


def _by_words(text: str) -> str | None:
    """The first verb decides: ``get-send-status`` reads, ``send-test`` writes.
    In ``projects-updater:get-project`` that of the operation goes first."""
    tool, sep, operation = text.partition(":")
    if sep and (access := _by_words(operation)):
        return access
    for w in words(tool):
        if w in WRITE_WORDS:
            return "write"
        if w in READ_WORDS:
            return "read"
    return None


def request_access(req: dict, tool: dict, ops: list[Operation]) -> str:
    method = req["method"].upper()
    if method in ("GET", "HEAD", "OPTIONS"):
        return "read"
    if method != "POST":
        return "write"
    # A POST may be a search: ask the tool, then the documented operation, then the path.
    ann = tool.get("annotations") or {}
    if ann.get("readOnlyHint") is True:
        return "read"
    op, same = match(ops, method, req["path"]) if ops else (None, False)
    documented = f"{op.operation_id} {op.summary}" if op is not None and same else ""
    return (_by_words(tool.get("name", "")) or _by_words(documented)
            or _by_words(req["path"].split("?")[0].rstrip("/").rsplit("/", 1)[-1]) or "write")


def tool_access(tool: dict, requests: Iterable[dict], ops: list[Operation]) -> str:
    """``read`` or ``write``. A write among the requests the tool sent in the
    audit's plain round settles it; only reads do not when the name says that
    it writes (it may look something up first and stop at a made-up answer).
    Without requests, its annotations and name (``unknown`` when these say
    nothing)."""
    seen = {request_access(r, tool, ops) for r in requests}
    ann = tool.get("annotations") or {}
    if "write" in seen:
        return "write"
    if ann.get("readOnlyHint") is True:
        return "read"
    if seen:
        return "write" if _by_words(tool.get("name", "")) == "write" else "read"
    if ann.get("readOnlyHint") is False:
        return "write"
    return _by_words(tool.get("name", "")) or "unknown"


def classify_tools(tools: dict[str, dict], audit_calls: Iterable[Any], ops: list[Operation] | None) -> dict[str, str]:
    sent: dict[str, list[dict]] = {}
    for c in audit_calls:
        if c.round == "plain":
            sent.setdefault(c.tool, []).extend(c.requests)
    return {name: tool_access(t, sent.get(name, []), ops or []) for name, t in tools.items()}


def score(kind: str, scenario: str, access: str) -> int:
    """1-9, or 0 for what is only informational."""
    if kind in INFORMATIONAL:
        return 0
    likelihood = LIKELIHOOD.get(scenario, (OCCASIONAL, ""))[0]
    impact = IMPACT.get(kind, MEDIUM)
    if kind == "silent-failure" and access == "write":
        if scenario == "empty-body":  # "deleted" with no body is how many APIs answer a write
            return 1
        impact = MEDIUM
    if kind == "hidden-failure" and access == "write":
        impact = HIGH
    if kind == "misleading-error" and scenario in ("401-json", "403-empty"):
        impact = LOW  # some APIs do answer that to what does not exist: see --missing-status
    return likelihood * impact


def verdict(points: int) -> str:
    return "info" if points == 0 else "report" if points >= 6 else "check" if points >= 3 else "theoretical"


def advice(kind: str, scenarios: list[str], access: str) -> str:
    """What a maintainer will ask first."""
    if kind in ("crash", "hang") and scenarios and set(scenarios) <= LOAD:
        return "every tool was called at once: confirm it with a single --tool"
    if kind == "runtime-crash":
        return ("workerd died, not the project's code, and production does not run the version pinned here: repeat it "
                "with the latest wrangler. The calls lost with it are not judged")
    if kind == "blocked-server":
        return "look for a pool of one worker, a lock or a shared request; a timeout on the API call limits the damage"
    if kind == "declared-wait":
        return "raise --hang-timeout above the announced wait to see whether it ends"
    if kind == "slow-answer":
        return "not a hang: raise --hang-timeout above the tool's own limit"
    if kind == "secret-leak" and set(scenarios) == {"400-echo-headers"}:
        return "only matters if the vendor's API really echoes the request headers"
    if kind == "hang":
        if access == "write":
            return ("the outcome of a write that is cut off is unknown: a plain timeout invites a retry that repeats "
                    "it. Propose an idempotency key, or an error that says the operation may have completed")
        if access == "read":
            return "safe to time out and retry"
        return "find out whether the tool writes before proposing a timeout"
    if scenarios and set(scenarios) == {"error-200"}:
        return "only matters if the vendor's API reports errors with status 200"
    if kind == "hidden-failure" and access != "write":
        return "the model tells the user that there is nothing, or gives incomplete data as complete"
    if kind == "misleading-error" and set(scenarios) <= {"401-json", "403-empty"}:
        return "check what the API answers to a wrong id: if it is this status, use --missing-status"
    if kind == "misleading-error":
        return "the model follows a wrong lead: compare the error with what the API really said"
    if kind == "altered-text":
        return "the API gets something else than what the user wrote: check whether it rejects it or stores it changed"
    if kind == "truncated-list":
        return "check that the vendor's API pages this list; the answer should give the cursor or say that there is more"
    if kind in ("silent-failure", "hidden-failure") and access == "write":
        return "the model believes that the operation was done"
    if kind == "code-env-exposure":
        return "any client reading the operator's credentials: report privately to the vendor and the SDK"
    if kind in ("code-network-egress", "code-file-read"):
        return "the sandbox does not confine what the tool's description promises; report privately"
    if kind in ("crash", "protocol-error") and access == "write" and UNKNOWN_OUTCOME & set(scenarios):
        return "the operation may have completed: the error should say so"
    return ""


@dataclass
class Group:
    """One kind of violation, with the same score, in tools of one access."""

    kind: str
    points: int
    access: str
    tools: list[str] = field(default_factory=list)
    scenarios: list[str] = field(default_factory=list)
    count: int = 0
    example: str = ""

    @property
    def verdict(self) -> str:
        return verdict(self.points)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "score": self.points, "verdict": self.verdict, "access": self.access,
                "count": self.count, "tools": self.tools,
                "scenarios": [{"name": s, "likelihood": LIKELIHOOD_NAMES[LIKELIHOOD.get(s, (OCCASIONAL, ""))[0]],
                               "why": LIKELIHOOD.get(s, (OCCASIONAL, ""))[1]} for s in self.scenarios],
                "advice": advice(self.kind, self.scenarios, self.access), "example": self.example}


def triage(findings: Iterable[tuple[str, str, str, str]], access: dict[str, str]) -> list[Group]:
    """Group ``(kind, scenario, tool, detail)`` by kind, score and access,
    the most promising first."""
    groups: dict[tuple, Group] = {}
    for kind, scenario, tool, detail in findings:
        acc = access.get(tool, "-" if tool == "*" else "unknown")
        points = score(kind, scenario, acc)
        g = groups.setdefault((kind, points, acc), Group(kind, points, acc))
        g.count += 1
        if tool not in g.tools:
            g.tools.append(tool)
        if scenario not in g.scenarios:
            g.scenarios.append(scenario)
        g.example = g.example or detail
    return sorted(groups.values(), key=lambda g: (-g.points, g.kind, g.access))


def markdown(groups: list[Group]) -> list[str]:
    counts = {v: sum(g.count for g in groups if g.verdict == v) for v in ("report", "check", "theoretical", "info")}
    lines = ["## Triage", "",
             f"{counts['report']} worth reporting, {counts['check']} to check first, {counts['theoretical']} "
             f"theoretical, {counts['info']} informational.", "",
             "Score = likelihood of the trigger in production (1-3) x impact (1-3). 6-9 `report`; 3-4 `check` how "
             "the real API behaves first; 1-2 `theoretical`.", ""]
    if not groups:
        return lines[:2] + ["Nothing to triage."]

    def some(names: list[str], n: int = 4) -> str:
        return ", ".join(f"`{x}`" for x in names[:n]) + (f" +{len(names) - n}" if len(names) > n else "")

    lines += ["| score | verdict | violation | access | tools | triggered by | note |", "|---|---|---|---|---|---|---|"]
    for g in groups:
        lines.append(f"| {g.points or '-'} | {g.verdict} | {g.kind} ({g.count}) | {g.access} | {some(g.tools)} | "
                     f"{some(g.scenarios, 5)} | {advice(g.kind, g.scenarios, g.access)} |")
    return lines

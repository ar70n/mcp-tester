"""Hypothesis strategies that produce *cases*: short sequences of messages
to send to the server.

Every strategy is built so that Hypothesis' shrinking leads to something a
human can read: lists shrink towards fewer elements, strings towards
shorter/ASCII ones, integers towards 0, ``one_of`` towards its first branch.
That is why the "boring" alternatives are listed first everywhere.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from hypothesis import strategies as st

from .. import spec
from ..client.session import CLIENT_INFO
from ..validation import is_valid_instance, make_validator
from .values import minimal_instance

KNOWN_METHODS = [
    "tools/list", "tools/call", "prompts/list", "prompts/get", "resources/list", "resources/read",
    "resources/templates/list", "completion/complete", "server/discover", "ping", "initialize",
    "logging/setLevel", "resources/subscribe", "resources/unsubscribe", "subscriptions/listen",
    "tasks/get", "tasks/update", "tasks/cancel",
]
KNOWN_NOTIFICATIONS = ["notifications/cancelled", "notifications/progress", "notifications/initialized",
                       "notifications/roots/list_changed"]

# Text that tends to break things, mixed with plain text.
WEIRD_TEXT = st.one_of(
    st.text(alphabet=st.characters(codec="ascii"), max_size=20),
    st.sampled_from(["", " ", "\u0000", "\ud800", "\udfff", "﻿", "‮", "😀", "\U0010ffff", "é",
                     " ", "\\", '"', "%s%n", "{{7*7}}", "../../../etc/passwd", "null", "NaN", "-0",
                     "a" * 300]),
    st.text(max_size=30),
)
NUMBERS = st.one_of(
    st.integers(min_value=-10, max_value=10),
    st.sampled_from([0, -1, 2**31 - 1, 2**31, 2**53 - 1, 2**53 + 1, 2**63, -(2**63) - 1, 10**30]),
    st.floats(allow_nan=False, allow_infinity=False),
)


def json_values(max_leaves: int = 12) -> st.SearchStrategy:
    leaves = st.one_of(st.none(), st.booleans(), NUMBERS, WEIRD_TEXT)
    return st.recursive(
        leaves,
        lambda children: st.one_of(st.lists(children, max_size=4),
                                   st.dictionaries(WEIRD_TEXT, children, max_size=4)),
        max_leaves=max_leaves,
    )


def json_objects() -> st.SearchStrategy:
    return st.dictionaries(WEIRD_TEXT, json_values(8), max_size=5)


@dataclass
class Case:
    """A fuzz example: messages to send (dicts are JSON-encoded, bytes are
    written verbatim) and a short human description."""

    target: str
    messages: list[Any] = field(default_factory=list)
    note: str = ""

    def describe(self) -> str:
        out = []
        for m in self.messages:
            if isinstance(m, bytes):
                out.append(repr(m[:200]))
            else:
                s = json.dumps(m, ensure_ascii=True)
                out.append(s if len(s) < 300 else s[:300] + "...")
        return " | ".join(out)


class CaseBuilder:
    """Builds requests for one era (adds ``_meta`` in the modern era)."""

    def __init__(self, era: str, version: str):
        self.era = era
        self.version = version

    def meta(self) -> dict:
        return {spec.META_PROTOCOL_VERSION: self.version, spec.META_CLIENT_INFO: dict(CLIENT_INFO),
                spec.META_CLIENT_CAPABILITIES: {}}

    def params(self, p: dict | None) -> dict | None:
        if self.era != "modern":
            return p
        out = dict(p or {})
        out["_meta"] = self.meta()
        return out

    def request(self, id: Any, method: str, params: dict | None) -> dict:
        msg = {"jsonrpc": "2.0", "id": id, "method": method}
        p = self.params(params)
        if p is not None:
            msg["params"] = p
        return msg


REQUEST_IDS = st.one_of(st.integers(min_value=1, max_value=10**6), st.text(min_size=1, max_size=12))


def _tool_strategy(tool: dict, valid: bool) -> st.SearchStrategy | None:
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return None
    v = make_validator(schema)
    if valid:
        try:
            from hypothesis_jsonschema import from_schema
            strat = from_schema(schema)
            strat.validate()
            return strat.filter(lambda a: isinstance(a, dict))
        except Exception:
            ok, inst = minimal_instance(schema)
            return st.just(inst) if ok else None
    ok, base = minimal_instance(schema)
    props = list((schema.get("properties") or {}).keys())

    def mutate(data):
        kind, key, val = data
        args = dict(base) if ok else {}
        if kind == "drop" and args:
            args.pop(sorted(args)[key % len(args)], None)
        elif kind == "set" and props:
            args[props[key % len(props)]] = val
        else:
            args = val if isinstance(val, dict) else {"value": val}
        return args

    mutations = st.tuples(st.sampled_from(["set", "drop", "replace"]), st.integers(0, 50), json_values(6)).map(mutate)
    return st.one_of(mutations, json_objects()).filter(lambda a: is_valid_instance(v, a) is False)


def case_strategies(profile, era: str, version: str, tools: list[dict]) -> dict[str, st.SearchStrategy]:
    """All fuzz targets applicable to this server/era, by name."""
    b = CaseBuilder(era, version)
    caps = profile.caps(era)
    out: dict[str, st.SearchStrategy] = {}

    # --- tools/call with schema-valid and schema-invalid arguments
    if "tools" in caps and tools:
        for valid in (True, False):
            pairs = []
            for t in tools:
                s = _tool_strategy(t, valid)
                if s is not None:
                    pairs.append(s.map(lambda a, name=t["name"]: (name, a)))
            if pairs:
                name = "tools-call-valid-args" if valid else "tools-call-invalid-args"
                out[name] = st.tuples(REQUEST_IDS, st.one_of(*pairs)).map(
                    lambda x, n=name: Case(n, [b.request(x[0], "tools/call", {"name": x[1][0], "arguments": x[1][1]})]))

    # --- arbitrary request envelopes: known/unknown methods, random params
    methods = st.one_of(st.sampled_from(KNOWN_METHODS), WEIRD_TEXT)

    def envelope(x):
        rid, method, params, with_meta, extra_top = x
        p = b.params(params) if with_meta else params
        msg: dict = {"jsonrpc": "2.0", "id": rid, "method": method}
        if p is not None:
            msg["params"] = p
        if extra_top:
            msg.update(extra_top)
        return Case("envelope", [msg])

    out["envelope"] = st.tuples(
        REQUEST_IDS, methods, st.one_of(st.none(), json_objects()), st.booleans(),
        st.one_of(st.none(), st.dictionaries(st.sampled_from(["x", "extra", "result", "error", "jsonrpc"]),
                                             json_values(3), min_size=1, max_size=2)),
    ).map(envelope)

    # --- notifications interleaved with a request (no response allowed to them)
    def notif_then_request(x):
        notes, rid = x
        msgs = [{"jsonrpc": "2.0", "method": m, **({"params": p} if p is not None else {})} for m, p in notes]
        probe = b.request(rid, "server/discover" if era == "modern" else "ping", {} if era == "modern" else None)
        return Case("notifications", msgs + [probe])

    out["notifications"] = st.tuples(
        st.lists(st.tuples(st.one_of(st.sampled_from(KNOWN_NOTIFICATIONS), WEIRD_TEXT),
                           st.one_of(st.none(), json_objects())), min_size=1, max_size=3),
        REQUEST_IDS,
    ).map(notif_then_request)

    # --- raw lines: arbitrary text / bytes (never containing a newline)
    raw = st.one_of(
        st.text(max_size=60).map(lambda s: s.encode("utf-8", "surrogatepass")),
        st.binary(max_size=60),
        json_values(10).map(lambda v: json.dumps(v).encode()),
    ).map(lambda bts: bts.replace(b"\n", b" "))
    out["raw-lines"] = st.lists(raw, min_size=1, max_size=3).map(lambda ls: Case("raw-lines", list(ls)))

    # --- _meta fuzzing (modern only)
    if era == "modern":
        meta_vals = st.dictionaries(
            st.one_of(st.sampled_from([spec.META_PROTOCOL_VERSION, spec.META_CLIENT_CAPABILITIES,
                                       spec.META_CLIENT_INFO, "io.modelcontextprotocol/logLevel", "progressToken"]),
                      WEIRD_TEXT),
            json_values(5), max_size=4)
        target_method = "tools/list" if "tools" in caps else "server/discover"
        out["meta"] = st.tuples(REQUEST_IDS, meta_vals, st.booleans()).map(
            lambda x: Case("meta", [{"jsonrpc": "2.0", "id": x[0], "method": target_method,
                                     "params": {"_meta": ({**b.meta(), **x[1]} if x[2] else x[1])}}]))

    # --- list methods with random cursors
    lists = [m for c, m in (("tools", "tools/list"), ("prompts", "prompts/list"), ("resources", "resources/list"),
                            ("resources", "resources/templates/list")) if c in caps]
    if lists:
        out["list-cursor"] = st.tuples(REQUEST_IDS, st.sampled_from(lists), json_values(4)).map(
            lambda x: Case("list-cursor", [b.request(x[0], x[1], {"cursor": x[2]})]))

    # --- resources/read and prompts/get with random inputs
    if "resources" in caps:
        uris = st.one_of(st.sampled_from([r.get("uri") for r in profile.resources if r.get("uri")] or ["x:"]),
                         WEIRD_TEXT, json_values(3))
        out["resources-read"] = st.tuples(REQUEST_IDS, uris).map(
            lambda x: Case("resources-read", [b.request(x[0], "resources/read", {"uri": x[1]})]))
    if "prompts" in caps:
        names = st.one_of(st.sampled_from([p.get("name") for p in profile.prompts if p.get("name")] or ["x"]),
                          WEIRD_TEXT)
        out["prompts-get"] = st.tuples(REQUEST_IDS, names, st.one_of(st.none(), json_objects())).map(
            lambda x: Case("prompts-get", [b.request(x[0], "prompts/get",
                                                     {"name": x[1], **({"arguments": x[2]} if x[2] is not None
                                                                       else {})})]))
    return out

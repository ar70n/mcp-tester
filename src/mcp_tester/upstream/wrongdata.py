"""Answers that make the model believe something false.

An API failure that the answer hides is worse than one that it reports badly:
the user is told "no results" when the API was down, or "done" when nothing
was done. These rules only read the text of the answer:

* ``hidden-failure``: a normal result, with nothing in it about the failure;
* ``misleading-error``: an error that says "not found" when the API said
  something else (no permission, too many requests, out of service);
* ``truncated-list``: the first page of a longer list, with nothing that
  tells that there is more.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection
from typing import Any

# Failures of the API that a tool cannot mistake for an answer (malformed
# bodies are left out: an empty list may be a correct reading of ``[]``).
REAL_FAILURES = {"status", "echo", "transport", "time"}
# The API itself says that the thing does not exist, or that the arguments are wrong.
ABOUT_THE_REQUEST = {"400-json", "404-html", "422-echo-input", "400-echo-headers"}

EMPTY = re.compile(
    r"""\b(no|0|zero)\b[^.\n]{0,60}?\b(found|match(es|ed|ing)?|results?|available|exists?|yet|named)\b
      | \bnot\s+(be\s+)?found\b | \bdoes(n't|\s+not)\s+exist\b | \b(could\s*n[o']t|cannot|can't|unable\s+to)\s+find\b
      | "?\w+"?:\s*\[\s*\]""", re.IGNORECASE | re.VERBOSE)
# That a thing does not exist. Narrower than EMPTY: an empty list, or "no data
# available", in an error is not a wrong reason.
NOT_THERE = re.compile(
    r"""\bnot\s+(be\s+)?found\b | \bdoes(n't|\s+not)\s+exist\b
      | \b(could\s*n[o']t|cannot|can't|unable\s+to)\s+find\b
      | \b(returned|found|got)\s+(no|0|zero)\s+(results?|match(es)?|items?)\b
      | \bno\s+(such\b | (?!(json|data|details|response|content|body|more|api|key|token|credentials?)\b)
                [\w'"./-]+(\s+[\w'"./-]+){0,3}?
                \s+(found|exists?|named)\b)""", re.IGNORECASE | re.VERBOSE)
NOTHING = re.compile(r"\s*(\[\s*\]|\{\s*\}|null|undefined|None)?\s*")
FAILURE = re.compile(
    r"""error|fail|invalid|exception|unauthori[sz]ed|forbidden|denied|unavailable|unexpected|timed?[ -]?out|abort
      | rate.?limit|too\s+many|problem|wrong|went\s+down|malformed|refused|expired|missing|unreachable|interrupted
      | \b(could|did|was|is|were|are|can|has|have)\s*n[o']t\b | \bunable\b | \bcannot\b | \bcan't\b | \btry\s+again
      | \b[45]\d\d\b | "(success|ok)":\s*false""", re.IGNORECASE | re.VERBOSE)
CAUSE = re.compile(
    r"""\b(4(?!04)\d\d|5\d\d)\b|unauthori[sz]ed|forbidden|denied|permission|api.?key|token|credential|authenticat
      | rate.?limit|too\s+many|server\s+error|unavailable|gateway|timed?[ -]?out|network|connect|fetch\s+failed|socket
      | abort|closed|terminated|reset|refused|reach|request\s+(failed|error)|http\s+error|EOF|protocol|decod|premature
      | internal\s+error|try\s+again""", re.IGNORECASE | re.VERBOSE)
MORE = re.compile(
    r"""more|next|cursor|page|offset|truncat|total|limit|showing|first\s+\d+|incomplete|partial|remaining|starting_after
      | \bafter\b""", re.IGNORECASE | re.VERBOSE)


def looks_empty(text: str) -> bool:
    """It says that there is nothing, or that the thing does not exist."""
    return bool(NOTHING.fullmatch(text) or EMPTY.search(text))


def says_failure(text: str) -> bool:
    """Something in it tells that the call did not work ("no results" does not)."""
    return bool(FAILURE.search(EMPTY.sub(" ", text)))


_FAILED = {"unavailable", "failed", "failure", "error", "errored"}
_REASON = ("reason", "message", "error", "detail", "details")


def _parts(node: Any) -> list[dict]:
    """Every object with a ``status``, however deep."""
    if isinstance(node, list):
        return [p for x in node for p in _parts(x)]
    if isinstance(node, dict):
        own = [node] if isinstance(node.get("status"), str) else []
        return own + [p for x in node.values() for p in _parts(x)]
    return []


def parts_failed(text: str) -> bool:
    """A structured answer about several parts, where each one says that it
    failed and why: the model cannot take it for data. One part with any
    other status is enough to doubt it."""
    decoder, parts, i = json.JSONDecoder(), [], 0
    while (i := min((n for n in (text.find("{", i), text.find("[", i)) if n >= 0), default=-1)) >= 0:
        try:
            node, i = decoder.raw_decode(text, i)
        except (ValueError, RecursionError):
            return False
        if isinstance(node, dict) and "status" in node:  # the whole call failed: that is what isError is for
            return False
        parts += _parts(node)
    return bool(parts) and all(p["status"].lower() in _FAILED and any(isinstance(p.get(k), str) and p[k].strip()
                                                                      for k in _REASON) for p in parts)


BLAMES_THE_KEY = re.compile(r"unauthori[sz]ed|forbidden|denied|permission|api.?key|token|credential|authenticat|password"
                            r"|log.?in|sign.?in", re.IGNORECASE)
MAY_BE_MISSING = re.compile(r"not\s+(be\s+)?found|exists?\b|typo|misspel|spelling|wrong\s+(id|name)|is\s+private"
                            r"|check\s+(that\s+)?the\s+(\w+\s+){0,2}(id|name)", re.IGNORECASE)


def _means_missing(scenario: str, missing: Collection[int]) -> bool:
    """Whether the API also gives this status for what does not exist
    (``missing``: --missing-status), to not reveal what is private."""
    return scenario[:3].isdigit() and int(scenario[:3]) in missing


def failure_as_result(text: str, category: str, scenario: str, missing: Collection[int] = ()) -> tuple[str, str]:
    """The problem of a normal result when the API failed."""
    if parts_failed(text):
        return "declared-failure", f"every part of the answer says that it failed, but not isError: {text[:200]!r}"
    honest = says_failure(text) or ((scenario in ABOUT_THE_REQUEST or _means_missing(scenario, missing)) and looks_empty(text) and not NOTHING.fullmatch(text))
    if honest or category not in REAL_FAILURES:
        return "silent-failure", f"API failure reported as success: {text[:200]!r}"
    how = "as if there was nothing" if looks_empty(text) else "with nothing about it"
    return "hidden-failure", f"API failure answered as a normal result, {how}: {text[:200]!r}"


def misleading_error(text: str, category: str, scenario: str, missing: Collection[int] = ()) -> tuple[str, str] | None:
    """The problem of a tool error that gives a wrong reason."""
    if category not in REAL_FAILURES or scenario in ABOUT_THE_REQUEST:
        return None
    if parts_failed(text):
        return None
    if _means_missing(scenario, missing):
        if BLAMES_THE_KEY.search(text) and not MAY_BE_MISSING.search(text):
            return "misleading-error", (f"this API answers {scenario[:3]} also when something does not exist, but the "
                                        f"error only blames the key: {text[:200]!r}")
        return None
    if not NOT_THERE.search(text) or CAUSE.search(EMPTY.sub(" ", text)):
        return None
    return "misleading-error", f"the API failed, but the error says that something does not exist: {text[:200]!r}"


def page_problem(text: str, asked_page_2: bool, page_2_failed: bool) -> tuple[str, str] | None:
    """The problem of a list whose first page had a pointer to the next one."""
    if page_2_failed:
        if says_failure(text) or MORE.search(text):
            return None
        return "hidden-failure", f"the second page failed, and the first one is given as if it was all: {text[:200]!r}"
    if asked_page_2 or MORE.search(text):
        return None
    return "truncated-list", ("the API said that there is another page: the tool did not ask for it, and its answer "
                              f"does not tell: {text[:200]!r}")

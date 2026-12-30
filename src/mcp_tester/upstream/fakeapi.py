"""Adversarial fake upstream API (stdlib only, runs as a standalone script).

An MCP server that wraps a SaaS API (search, database, payments...) only runs
its own code when the API answers. To test that code without touching the
vendor's production, this server impersonates the API and answers according
to a *scenario*: a plausible response (control), malformed bodies, huge
bodies, odd status codes, redirects, stalls...

It listens on three ports:

* ``--http-port`` (plain HTTP) and ``--https-port`` (TLS, certificate for the
  impersonated host names): the data plane, any method and path;
* ``--control-port``: ``POST /config {"scenario": ..., "profile": ...}``
  selects the behaviour and clears the request log (``"healthy"``: globs of
  paths that keep their control answer; ``"fixed"``: ``[glob, body]`` pairs
  with a given answer in every scenario); ``POST /openapi
  {"routes": [{"method", "template", "body"}]}`` loads the answers of the
  ``openapi`` profile; ``GET /requests`` returns
  what the server under test sent (headers and body), so the tester can check
  e.g. where the API key went.

It is meant to run inside a container on an ``--internal`` Docker network
with network aliases for the vendor host names, so that the server under
test resolves ``api.vendor.com`` to this process and has no route to the
Internet. It is a single file without imports from the package so that it can
be mounted and run as is in a stock ``python`` image.
"""

from __future__ import annotations

import argparse
import copy
import fnmatch
import json
import re
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

MB = 1024 * 1024
MAX_FULL_REQUESTS = 2000  # beyond this many requests in a scenario, headers and bodies are not logged

# --------------------------------------------------------------------------
# Profiles: plausible "OK" bodies per vendor endpoint (method, path prefix).
# They only need to be realistic enough for the server's happy path to run.
# --------------------------------------------------------------------------

def _tavily_ok(method: str, path: str, body: Any) -> Any:
    if path.startswith("/search"):
        q = body.get("query", "q") if isinstance(body, dict) else "q"
        return {"query": q, "answer": None, "images": [], "follow_up_questions": None,
                "results": [{"title": "Example result", "url": "https://example.com/a",
                             "content": "Example content about the query.", "score": 0.9,
                             "raw_content": None, "id": "res-1"}],
                "response_time": 0.5, "request_id": "req-ok-1"}
    if path.startswith("/extract"):
        return {"results": [{"url": "https://example.com/a", "title": "Example",
                             "raw_content": "Example extracted page text."}],
                "failed_results": [], "response_time": 0.4, "request_id": "req-ok-2"}
    if path.startswith("/crawl"):
        return {"base_url": "https://example.com", "results": [
            {"url": "https://example.com/a", "raw_content": "Crawled page text."}], "response_time": 1.0}
    if path.startswith("/map"):
        return {"base_url": "https://example.com", "results": ["https://example.com/a"], "response_time": 0.3}
    if path.startswith("/research") and method == "GET":
        return {"request_id": "rs-1", "status": "completed", "content": "Research report text."}
    if path.startswith("/research"):
        return {"request_id": "rs-1", "status": "pending"}
    if path.startswith("/feedback"):
        return {"success": True, "feedback_id": "fb-1", "response_time": 0.1}
    return {"results": []}


def _exa_ok(method: str, path: str, body: Any) -> Any:
    if path.startswith("/search"):
        return {"requestId": "req-ok-1", "resolvedSearchType": "neural", "searchTime": 12.5,
                "results": [{"id": "https://example.com/a", "title": "Example result",
                             "url": "https://example.com/a", "publishedDate": "2026-01-01T00:00:00.000Z",
                             "author": "Someone", "text": "Example page text.",
                             "highlights": ["Example highlight."], "highlightScores": [0.5]}],
                "costDollars": {"total": 0.005}}
    if path.startswith("/contents"):
        return {"requestId": "req-ok-2",
                "results": [{"id": "https://example.com/a", "url": "https://example.com/a",
                             "title": "Example", "text": "Example page text."}],
                "statuses": [{"id": "https://example.com/a", "status": "success", "source": "cached"}]}
    if path.startswith("/agent/runs/") and method == "GET":  # agent_run resumed with a runId: polled
        return {"id": "agent_run_1", "object": "agent_run", "status": "completed", "createdAt": 1,
                "output": {"content": "Agent output text."}}
    if path.startswith("/research/v1/") or method == "GET":
        return {"researchId": "r_1", "id": "r_1", "status": "completed", "createdAt": 1,
                "output": {"content": "Research report text."}, "data": []}
    if path.startswith("/research"):
        return {"researchId": "r_1", "id": "r_1", "status": "running", "createdAt": 1}
    return {"id": "agent_run_1", "status": "completed", "results": [], "output": {"content": "ok"}}


class RawBody:
    """A non-JSON OK body from a profile (e.g. multipart). Scenarios that rewrite
    JSON leave it as is; those that cut or corrupt bytes work on ``data``."""

    def __init__(self, content_type: str, data: bytes):
        self.content_type, self.data = content_type, data


def _encode(obj: Any) -> bytes:
    return obj.data if isinstance(obj, RawBody) else json.dumps(obj).encode("utf-8")


SB_REF = "abcdefghijklmnopqrst"  # 20 letters, like a real project ref
SB_NOW = "2026-01-01T00:00:00.000Z"


def _sb_project(ref: str = SB_REF) -> dict:
    return {"id": ref, "ref": ref, "organization_id": "acme", "organization_slug": "acme", "name": "Project",
            "region": "us-east-1", "created_at": SB_NOW, "status": "ACTIVE_HEALTHY",
            "database": {"host": f"db.{ref}.supabase.co", "version": "17.6.1.054", "postgres_engine": "17",
                         "release_channel": "ga"}}


def _sb_branch() -> dict:
    return {"id": "11111111-1111-4111-8111-111111111111", "name": "dev", "project_ref": "bcdefghijklmnopqrstu",
            "parent_project_ref": SB_REF, "is_default": False, "persistent": False, "status": "FUNCTIONS_DEPLOYED",
            "created_at": SB_NOW, "updated_at": SB_NOW, "with_data": False}


SB_DOCS_SCHEMA = ("schema { query: RootQueryType } type RootQueryType { searchDocs(query: String!, limit: Int): "
                  "SearchResultCollection } type SearchResultCollection { nodes: [SearchResult!]! } "
                  "type SearchResult { title: String href: String content: String }")
SB_TABLE_ROW = {"id": 16385, "schema": "public", "name": "todos", "rls_enabled": True, "rls_forced": False,
                "replica_identity": "DEFAULT", "bytes": 8192, "size": "8192 bytes", "live_rows_estimate": 1,
                "dead_rows_estimate": 0, "comment": None, "partition_of": None, "primary_keys": [],
                "relationships": []}
SB_EXTENSION_ROW = {"name": "pgcrypto", "schema": "extensions", "default_version": "1.3", "installed_version": "1.3",
                    "comment": "cryptographic functions"}


def _graphql_query(path: str) -> str:
    from urllib.parse import parse_qs, urlsplit
    return (parse_qs(urlsplit(path).query).get("query") or [""])[0]


def _supabase_ok(method: str, path: str, body: Any) -> Any:
    """Supabase Management API (api.supabase.com), shapes from supabase/mcp's dev/mock-api.ts.
    Many endpoints answer with a bare array at the root. Also the docs Content API
    (supabase.com/docs/api/graphql) and the feedback endpoint (a supabase.co PostgREST)."""
    import re
    p = path.split("?")[0].rstrip("/")
    seg = p.split("/")
    if p == "/docs/api/graphql":
        if "".join(_graphql_query(path).split()) == "{schema}":
            return {"data": {"schema": SB_DOCS_SCHEMA}}
        return {"data": {"searchDocs": {"nodes": [{"title": "Row Level Security", "href": "https://supabase.com/docs/a",
                                                   "content": "Example docs text."}]}}}
    if p == "/rest/v1/rpc/submit_interfaces_feedback":
        return "22222222-2222-4222-8222-222222222222"  # the delete token, a bare JSON string
    if p.startswith("/rest/v1/"):
        return []
    if p == "/v1/organizations":
        return [{"id": "acme", "slug": "acme", "name": "Acme"}]
    if re.fullmatch(r"/v1/organizations/[^/]+", p):
        return {"id": "acme", "name": "Acme", "plan": "pro", "opt_in_tags": [], "allowed_release_channels": ["ga"]}
    if p == "/v1/projects":
        return [_sb_project()] if method == "GET" else {k: v for k, v in _sb_project().items() if k != "database"}
    if re.fullmatch(r"/v1/projects/[^/]+", p):
        return _sb_project(seg[3])
    if p.endswith("/database/query"):
        sql = body.get("query", "") if isinstance(body, dict) else ""
        if "relrowsecurity" in sql:  # pg-meta tables.sql (list_tables)
            return [dict(SB_TABLE_ROW)]
        if "default_version" in sql:  # pg-meta extensions.sql (list_extensions)
            return [dict(SB_EXTENSION_ROW)]
        return [{"?column?": 1}]
    if p.endswith("/database/migrations"):
        return [{"version": "20260101000000", "name": "init"}] if method == "GET" else {}
    if p.endswith("/api-keys/legacy"):
        return {"enabled": True}
    if p.endswith("/api-keys"):
        return [{"api_key": "sb_publishable_AbCdEfGhIjKlMnOpQrStUv_0123456", "id": "publishable-default",
                 "name": "default", "type": "publishable"}]
    if p.endswith("/branches") or "/branches/" in p:
        return [_sb_branch()] if method == "GET" and p.endswith("/branches") else _sb_branch()
    if p.endswith("/functions"):
        return [{"id": "f1", "slug": "hello", "name": "hello", "status": "ACTIVE", "version": 1,
                 "created_at": 1, "updated_at": 1, "verify_jwt": True, "import_map": False,
                 "entrypoint_path": "index.ts"}]
    if p.endswith("/body") and "/functions/" in p:  # the deployed files, as multipart/form-data
        b = "mcpt-boundary"
        part = (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="index.ts"\r\n'
                f"Content-Type: application/typescript\r\n\r\nDeno.serve(() => new Response('ok'))\r\n--{b}--\r\n")
        return RawBody(f"multipart/form-data; boundary={b}", part.encode())
    if "/functions/" in p:
        return {"id": "f1", "slug": seg[-1], "name": seg[-1], "status": "ACTIVE", "version": 1,
                "created_at": 1, "updated_at": 1, "verify_jwt": True, "entrypoint_path": "index.ts"}
    if p.endswith("/storage/buckets"):
        return [{"id": "b1", "name": "public", "owner": "", "public": True, "created_at": SB_NOW,
                 "updated_at": SB_NOW}]
    if p.endswith("/config/storage"):
        return {"fileSizeLimit": 52428800, "features": {"imageTransformation": {"enabled": True},
                                                       "s3Protocol": {"enabled": False}}}
    if p.endswith("/secrets"):
        return []
    if "/advisors/" in p:
        return {"lints": []}
    if p.endswith("/types/typescript"):
        return {"types": "export type Json = string"}
    if "/analytics/endpoints/logs" in p:
        return {"result": [{"timestamp": 1, "event_message": "Example log line."}]}
    if p == "/v1/profile":
        return {"id": "mock-user", "username": "mock", "primary_email": "mock@example.com"}
    if "/notebooks" in p:
        attrs = {"name": "Notebook", "description": None, "favorite": False, "inserted_at": SB_NOW,
                 "updated_at": SB_NOW, "owner": {"id": 1, "username": "mock"}, "updated_by": None}
        if p.endswith("/notebooks") and method == "GET":
            return {"data": [{"id": "n1", "type": "notebook", "attributes": attrs}], "links": {"next": None}}
        content = {"schema_version": 1, "cells": [{"id": "c1", "type": "markdown", "text": "Notes."},
                                                  {"id": "c2", "type": "database", "sql": "select 1",
                                                   "row_limit": 100}]}
        return {"data": {"id": "n1", "type": "notebook", "attributes": {**attrs, "content": content}}}
    return {}


NEON_NOW = "2026-01-01T00:00:00Z"
NEON_ORG = {"id": "org-1", "name": "Org", "handle": "org", "plan": "free", "created_at": NEON_NOW,
            "managed_by": "console", "updated_at": NEON_NOW}
NEON_PROJECT = {"id": "proj-1", "platform_id": "aws", "region_id": "aws-us-east-2", "name": "Project",
                "provisioner": "k8s-neonvm", "pg_version": 17, "proxy_host": "us-east-2.aws.neon.tech",
                "branch_logical_size_limit": 0, "branch_logical_size_limit_bytes": 0, "store_passwords": True,
                "active_time": 0, "cpu_used_sec": 0, "creation_source": "console", "created_at": NEON_NOW,
                "updated_at": NEON_NOW, "owner_id": "org-1", "org_id": "org-1", "history_retention_seconds": 86400,
                "settings": {}}
NEON_BRANCH = {"id": "br-1", "project_id": "proj-1", "name": "main", "current_state": "ready",
               "state_changed_at": NEON_NOW, "creation_source": "console", "default": True, "protected": False,
               "primary": True, "cpu_used_sec": 0, "compute_time_seconds": 0, "active_time_seconds": 0,
               "written_data_bytes": 0, "data_transfer_bytes": 0, "created_at": NEON_NOW, "updated_at": NEON_NOW}


def _neon_ok(method: str, path: str, body: Any) -> Any:
    """Neon API v2 (console.neon.tech/api/v2) for an organization API key; shapes from
    @neondatabase/api-client. Only what the read-only project/branch tools need."""
    p = path.split("?")[0].rstrip("/")
    if p.startswith("/api/v2"):
        p = p[len("/api/v2"):]
    seg = p.strip("/").split("/")
    if p == "/auth":
        return {"auth_method": "api_key_org", "account_id": "org-1"}
    if p.startswith("/organizations/"):
        return NEON_ORG
    if p == "/users/me/organizations":
        return {"organizations": [NEON_ORG]}
    if p == "/users/me":
        return {"id": "user-1", "email": "mock@example.com", "name": "Mock", "last_name": "", "login": "mock",
                "image": "", "projects_limit": 10, "branches_limit": 10, "max_autoscaling_limit": 1,
                "plan": "free", "auth_accounts": []}
    # Neon pages with a cursor (the last item's id) until a page comes back empty.
    last_page = "cursor=" in path.partition("?")[2]
    if p == "/projects/count":
        return {"count": 1}
    if p == "/projects":
        return {"projects": [] if last_page else [NEON_PROJECT], "pagination": {"cursor": "proj-1"},
                "applications": {}, "integrations": {}}
    if seg[0] == "projects" and len(seg) == 2:  # GET /projects/{id} carries the consumption fields
        return {"project": {**NEON_PROJECT, "data_storage_bytes_hour": 0, "data_transfer_bytes": 0,
                            "written_data_bytes": 0, "compute_time_seconds": 0, "active_time_seconds": 0,
                            "consumption_period_start": NEON_NOW, "consumption_period_end": NEON_NOW}}
    if seg[0] == "projects" and len(seg) >= 3 and seg[2] == "branches":
        if len(seg) == 3:
            return {"branches": [] if last_page else [NEON_BRANCH], "annotations": {},
                    "pagination": {"next": "br-1", "sort_by": "updated_at", "sort_order": "DESC"}}
        if len(seg) == 4:
            return {"branch": NEON_BRANCH, "annotations": {}}
        if seg[4] == "databases":
            return {"databases": [{"id": 1, "branch_id": "br-1", "name": "neondb", "owner_name": "neondb_owner",
                                   "created_at": NEON_NOW, "updated_at": NEON_NOW}]}
        if seg[4] == "roles":
            return {"roles": [{"branch_id": "br-1", "name": "neondb_owner", "protected": False,
                               "created_at": NEON_NOW, "updated_at": NEON_NOW}]}
        if seg[4] == "endpoints":
            return {"endpoints": []}
    if seg[0] == "projects" and len(seg) >= 3 and seg[2] == "endpoints":
        return {"endpoints": []}
    return {}


FC_DOC = {"markdown": "# Example\n\nExample page text.",
          "metadata": {"title": "Example", "description": "Example page", "language": "en",
                       "sourceURL": "https://example.com/a", "url": "https://example.com/a",
                       "statusCode": 200, "contentType": "text/html", "scrapeId": "scrape-1",
                       "creditsUsed": 1}}


def _firecrawl_ok(method: str, path: str, body: Any) -> Any:
    """Firecrawl API v2 (api.firecrawl.dev, or FIRECRAWL_API_URL for a self-hosted
    instance); shapes from the ``firecrawl`` JS SDK. Async jobs (crawl, batch
    scrape, agent, extract) answer ``completed`` at once so that one status call
    is enough; crawl/batch status pages with an absolute ``next`` URL until it is
    null."""
    p = path.split("?")[0].rstrip("/")
    if p.startswith("/v1/") or p.startswith("/v2/"):
        p = p[3:]
    seg = p.strip("/").split("/")
    head = seg[0] if seg else ""
    if head == "scrape" and len(seg) == 1:
        return {"success": True, "data": FC_DOC}
    if head == "map":
        return {"success": True, "links": [{"url": "https://example.com/a", "title": "Example",
                                             "description": "Example page"}]}
    if head == "search" and len(seg) == 1:
        return {"success": True, "data": {"web": [{"url": "https://example.com/a", "title": "Example result",
                                                   "description": "Example content about the query.",
                                                   "position": 1}]},
                "creditsUsed": 2, "id": "search-1"}
    if head == "parse":
        return {"success": True, "data": FC_DOC}
    if head in ("crawl", "batch") or (head == "extract") or (head == "agent"):
        jobs = [s for s in seg if s not in ("crawl", "batch", "scrape", "extract", "agent")]
        if method == "POST" and not jobs:
            return {"success": True, "id": "job-1", "url": "https://api.firecrawl.dev/v2/" + p.strip("/") + "/job-1"}
        if seg[-1] == "errors":
            return {"errors": [], "robotsBlocked": []}
        if head == "agent":
            return {"success": True, "status": "completed", "data": {"answer": "Example agent answer."},
                    "creditsUsed": 3, "expiresAt": "2026-12-31T00:00:00.000Z"}
        if head == "extract":
            return {"success": True, "status": "completed", "data": {"answer": "Example extract."},
                    "expiresAt": "2026-12-31T00:00:00.000Z"}
        return {"success": True, "status": "completed", "completed": 1, "total": 1, "creditsUsed": 1,
                "expiresAt": "2026-12-31T00:00:00.000Z", "next": None, "data": [FC_DOC]}
    if head == "team":
        if "token-usage" in seg:
            return {"success": True, "data": {"remainingTokens": 1000, "planTokens": 1000,
                                              "billingPeriodStart": None, "billingPeriodEnd": None}}
        if "queue-status" in seg:
            return {"success": True, "jobsInQueue": 0, "activeJobsInQueue": 0, "waitingJobsInQueue": 0,
                    "maxConcurrency": 2, "mostRecentSuccess": None}
        if "historical" in seg:
            return {"success": True, "periods": [{"startDate": "2026-12-01T00:00:00.000Z",
                                                  "endDate": "2026-12-31T00:00:00.000Z", "creditsUsed": 10}]}
        return {"success": True, "data": {"remainingCredits": 500, "planCredits": 500,
                                          "billingPeriodStart": "2026-12-01T00:00:00.000Z",
                                          "billingPeriodEnd": "2026-12-31T00:00:00.000Z"}}
    if head == "monitor":
        mon = {"id": "mon-1", "name": "Example monitor", "status": "active", "cron": "0 * * * *",
               "timezone": "UTC", "createdAt": "2026-12-01T00:00:00.000Z"}
        if len(seg) == 1:
            return {"success": True, "data": [mon] if method == "GET" else mon}
        if "checks" in seg:
            check = {"id": "chk-1", "monitorId": "mon-1", "status": "completed",
                     "createdAt": "2026-12-01T00:00:00.000Z", "pages": []}
            return {"success": True, "data": check if len(seg) == 4 else [check]}
        return {"success": True, "data": mon}
    if head == "feedback":
        return {"success": True, "id": "fb-1"}
    return {"success": True, "data": [{"title": "Example", "url": "https://example.com/a",
                                       "content": "Example text."}]}


def _generic_ok(method: str, path: str, body: Any) -> Any:
    return {"results": [{"title": "Example", "url": "https://example.com/a", "content": "Example text."}]}


def _perplexity_ok(method: str, path: str, body: Any) -> Any:
    """Perplexity API (api.perplexity.ai, or PERPLEXITY_BASE_URL): ``/search``,
    ``/v1/context`` and ``/v1/agent`` (always streamed as SSE by the official
    MCP server, which waits for ``response.completed``)."""
    p = path.split("?")[0].rstrip("/")
    if p.endswith("/search"):
        return {"results": [{"title": "Example result", "url": "https://example.com/a",
                             "snippet": "Example content about the query.", "date": "2026-01-01"}]}
    if p.endswith("/v1/context"):
        urls = body.get("urls") if isinstance(body, dict) else None
        url = urls[0] if isinstance(urls, list) and urls and isinstance(urls[0], str) else "https://example.com/a"
        return {"request_id": "req-1", "results": [{"url": url, "status": {"type": "success", "status_code": 200},
                                                     "markdown": "# Example\n\nExample page."}],
                "usage": {"fetched_urls": 1}}
    if "/agent" in p:
        if p.endswith("/cancel"):
            return {"id": "resp-1", "status": "cancelled"}
        resp = {"id": "resp-1", "status": "completed", "model": "sonar",
                "output": [{"type": "message", "role": "assistant",
                            "content": [{"type": "output_text", "text": "Example answer."}]}]}
        events = [("response.created", {"type": "response.created", "response": {"id": "resp-1", "status": "in_progress"}}),
                  ("response.completed", {"type": "response.completed", "response": resp})]
        data = "".join(f"event: {n}\ndata: {json.dumps(d)}\n\n" for n, d in events)
        return RawBody("text/event-stream", data.encode("utf-8"))
    return {"results": []}


# Routes uploaded by the runner for ``--openapi`` (control ``POST /openapi``):
# (method, compiled path template, specificity, body).
OPENAPI_ROUTES: list[tuple[str, re.Pattern[str], int, Any]] = []


def template_regex(template: str) -> re.Pattern[str]:
    """An OpenAPI path template as a regex matching the end of a request path
    (the server's base path comes before it); a trailing slash is optional."""
    parts = re.split(r"(\{[^}/]+\})", template.rstrip("/"))
    rx = "".join("[^/]+" if p.startswith("{") and p.endswith("}") else re.escape(p) for p in parts)
    return re.compile("(?:^|.*?)" + rx + "/?$")


def set_openapi_routes(routes: list[dict]) -> None:
    compiled = []
    for r in routes:
        literal = len(re.sub(r"\{[^}/]+\}", "", r["template"]))
        compiled.append((r["method"].upper(), template_regex(r["template"]), literal, r.get("body")))
    OPENAPI_ROUTES[:] = compiled


def _openapi_ok(method: str, path: str, body: Any) -> Any:
    """Profile ``openapi``: the answer of the operation whose path template
    matches best (most literal characters; same method first)."""
    p = path.split("?")[0]
    best = None
    for m, rx, literal, answer in OPENAPI_ROUTES:
        if rx.match(p):
            key = (m == method.upper(), literal)
            if best is None or key > best[0]:
                best = (key, answer)
    if best is None:
        return _generic_ok(method, path, body)
    return copy.deepcopy(best[1]) if best[1] is not None else {}


PH_NOW = "2026-01-01T00:00:00Z"
PH_ORG = {"id": "01900000-0000-7000-8000-000000000001", "name": "Acme", "slug": "acme", "created_at": PH_NOW,
          "is_ai_data_processing_approved": True, "available_product_features": []}
PH_TEAM = {"id": 1, "name": "Project", "timezone": "UTC", "organization": PH_ORG["id"], "uuid": PH_ORG["id"],
           "api_token": "phc_mcpt", "created_at": PH_NOW}


def _posthog_ok(method: str, path: str, body: Any) -> Any:
    """PostHog API (us.posthog.com / eu.posthog.com). Only what decides which tools
    exist and in which project: the caller, its key, organization and project. Every
    other endpoint is a DRF list or object with the fields most entities share."""
    p = path.split("?")[0].rstrip("/")
    seg = p.strip("/").split("/")
    if p.startswith("/api/users/"):
        return {"id": 1, "uuid": PH_ORG["id"], "distinct_id": "mcpt-user", "first_name": "Mock", "last_name": "",
                "email": "mock@example.com", "is_staff": False, "team": PH_TEAM, "organization": PH_ORG,
                "organizations": [PH_ORG]}
    if p.startswith("/api/personal_api_keys/"):
        return {"id": "key-1", "label": "mcpt", "scopes": ["*"], "scoped_teams": [], "scoped_organizations": [],
                "user_id": 1, "created_at": PH_NOW}
    if seg[:2] == ["api", "organizations"] and len(seg) <= 3:
        return PH_ORG if len(seg) == 3 else {"count": 1, "next": None, "previous": None, "results": [PH_ORG]}
    if seg[:2] in (["api", "projects"], ["api", "environments"]) and len(seg) <= 3:
        return PH_TEAM if len(seg) == 3 else {"count": 1, "next": None, "previous": None, "results": [PH_TEAM]}
    if p.endswith("/query"):
        return {"results": [["$pageview", 1]], "columns": ["event", "count"], "types": [], "hasMore": False}
    item = {"id": 1, "uuid": PH_ORG["id"], "short_id": "abc123", "key": "example", "name": "Example",
            "description": "", "created_at": PH_NOW, "updated_at": PH_NOW, "deleted": False, "active": True,
            "tags": [], "filters": {"groups": []}, "tiles": []}
    if method == "GET" and not (seg[-1].isdigit() or "mcpt-test" in seg[-1]):
        return {"count": 1, "next": None, "previous": None, "results": [item]}
    return item


PROFILES: dict[str, Callable[[str, str, Any], Any]] = {
    "openapi": _openapi_ok,
    "tavily": _tavily_ok, "exa": _exa_ok, "supabase": _supabase_ok, "neon": _neon_ok, "firecrawl": _firecrawl_ok,
    "perplexity": _perplexity_ok, "posthog": _posthog_ok,
    "generic": _generic_ok,
}


def _supabase_stable(method: str, path: str) -> bool:
    # tools/list fetches the docs GraphQL schema (search_docs' description), and a
    # failure there takes the whole list down (a separate finding). Keep it out of
    # the scenario so that the faults reach the tool calls.
    return path.split("?")[0].rstrip("/") == "/docs/api/graphql" and \
        "".join(_graphql_query(path).split()) == "{schema}"


# Requests that get the profile's OK answer whatever the scenario: what the
# server needs just to list its tools.
def _neon_stable(method: str, path: str) -> bool:
    # Every MCP request authenticates the API key with GET /auth and looks the
    # account up (an organization key: GET /organizations/{id}); a fault there
    # is an authentication failure (HTTP 401 from the MCP endpoint), not a tool
    # result. Keep it out of the scenario so that the faults reach the tools.
    p = path.split("?")[0].rstrip("/")
    return p in ("/api/v2/auth", "/api/v2/users/me") or p.startswith("/api/v2/organizations/")


STABLE: dict[str, Callable[[str, str], bool]] = {"supabase": _supabase_stable, "neon": _neon_stable}

TEXT_KEYS = {"content", "raw_content", "text", "title", "answer", "highlights", "summary", "author", "markdown",
             "description"}


def _map_text(obj: Any, fn: Callable[[str], Any]) -> Any:
    """Replace the free-text fields (by key name) of a JSON value."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in TEXT_KEYS and isinstance(v, str):
                out[k] = fn(v)
            elif k in TEXT_KEYS and isinstance(v, list) and all(isinstance(x, str) for x in v):
                out[k] = [fn(x) for x in v]
            else:
                out[k] = _map_text(v, fn)
        return out
    if isinstance(obj, list):
        return [_map_text(x, fn) for x in obj]
    return obj


def _null_leaves(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: (_null_leaves(v) if isinstance(v, (dict, list)) else None) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_null_leaves(x) for x in obj]
    return None


def _results_key(obj: Any) -> str | None:
    if isinstance(obj, dict):
        for k in ("results", "data", "output"):
            if k in obj:
                return k
        for k, v in obj.items():  # e.g. Neon: {"projects": [...], "pagination": {...}}
            if isinstance(v, list):
                return k
    return None


WEIRD_UNICODE = ("café ‮RTL-override‬ zero​width \u0000NUL ﻿BOM "
                 "\U0001F600 combining é́́ ￿")

# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------

class Reply:
    """What the data plane sends back. ``raw`` bypasses the JSON encoding."""

    def __init__(self, status: int = 200, body: Any = None, raw: bytes | None = None,
                 headers: dict[str, str] | None = None, action: str | None = None, **kw: Any):
        self.status, self.body, self.raw = status, body, raw
        self.headers = headers or {}
        self.action = action  # None | stall | trickle | close | short-body
        self.kw = kw


def _echo_422(req: dict) -> Reply:
    # FastAPI/pydantic v2 style validation error: echoes the offending input,
    # which for a body-level error is the whole request body.
    try:
        inp: Any = json.loads(req["body"] or b"null")
    except ValueError:
        inp = req["body"].decode("utf-8", "replace")
    return Reply(422, {"detail": [{"type": "missing", "loc": ["body", "mcpt_required_field"],
                                   "msg": "Field required", "input": inp}]})


def _echo_headers_400(req: dict) -> Reply:
    return Reply(400, {"error": "Bad request", "request": {"headers": req["headers"], "path": req["path"]}})


def _huge(ok: Any) -> Reply:
    chunk = ("Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 18500)[: 1 * MB]
    return Reply(200, _map_text(ok, lambda s: chunk))


MANY_RESULTS = 20_000
MANY_RESULTS_BYTES = 10_000_000


def _many_copies(item: Any) -> list:
    """Up to 20k copies of one result, but no more than ~10 MB in all: an item
    generated from a large schema (hundreds of KB) would otherwise make a
    multi-GB body that ties up the fake API instead of testing the server."""
    size = len(json.dumps(item, default=str)) or 1
    n = max(10, min(MANY_RESULTS, MANY_RESULTS_BYTES // size))
    return [copy.deepcopy(item) for _ in range(n)]


def _many_results(ok: Any) -> Reply:
    if isinstance(ok, list):  # a bare array at the root (e.g. Supabase's list endpoints)
        return Reply(200, _many_copies(ok[0]) if ok else ok)
    key = _results_key(ok)
    if key and isinstance(ok[key], list) and ok[key]:
        ok = dict(ok)
        ok[key] = _many_copies(ok[key][0])
    return Reply(200, ok)


DEEP_LEVELS = 100_000


def _deep_nesting(ok: Any) -> Reply:
    """The main field (or the first string) becomes 100k nested arrays: a
    recursive parser or serializer (JSON.stringify, json.dumps, a schema
    validator) runs out of stack."""
    marker = "__mcpt_deep__"
    if isinstance(ok, RawBody):
        return Reply(200, ok)
    key = _results_key(ok) if isinstance(ok, dict) else None
    if key:
        body = dict(ok)
        body[key] = marker
    elif isinstance(ok, dict) and ok:
        body = dict(ok)
        body[next(iter(ok))] = marker
    else:
        body = marker
    deep = b"[" * DEEP_LEVELS + b"]" * DEEP_LEVELS
    return Reply(200, raw=_encode(body).replace(f'"{marker}"'.encode(), deep, 1),
                 headers={"Content-Type": "application/json"})


def _wrong_types(ok: Any) -> Reply:
    if isinstance(ok, list):
        return Reply(200, "not-a-list")
    # Without a list, the main field gets the wrong type (e.g. {"project": "not-a-list"}),
    # so that the scenario is still a fault and not the OK body under another name.
    key = _results_key(ok) or (next(iter(ok)) if isinstance(ok, dict) and ok else None)
    if key:
        ok = dict(ok)
        ok[key] = "not-a-list"
    return Reply(200, ok)


def _bad_items(ok: Any) -> Reply:
    if isinstance(ok, list):
        return Reply(200, [None, 42, "string-item", [], {"unexpected": True}])
    key = _results_key(ok)
    if key:
        ok = dict(ok)
        ok[key] = [None, 42, "string-item", [], {"unexpected": True}]
    return Reply(200, ok)


def _gzip_garbage(ok: Any) -> Reply:
    return Reply(200, raw=b"\x1f\x8b\x08\x00garbage-not-gzip" * 8,
                 headers={"Content-Type": "application/json", "Content-Encoding": "gzip"})


PAGE_CURSOR = "mcpt-same-cursor"
NEXT_KEYS = ("next_cursor", "nextCursor", "next_page_token", "nextPageToken", "next_page", "nextPage")


CURSOR_PARAMS = ("cursor", "page[after]", "starting_after", "after", "page_token", "pageToken", "next")


def _first_page_path(path: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlsplit
    u = urlsplit(path)
    q = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True) if k not in CURSOR_PARAMS]
    return u.path + ("?" + urlencode(q, safe="[]") if q else "")


def _paginate_forever(ok: Any, req: dict) -> Reply:
    """An API that ignores the page cursor: whatever page is asked for, the
    answer is the first page again, with a next-page pointer that never
    advances (JSON:API ``links.next``, cursor/token fields at the top or in a
    ``pagination`` object, ``has_more`` kept true; Stripe-style lists page
    with the last item's id, which never changes either). A client that
    follows the pointer without a page cap or a progress check never stops.
    Responses without a pointer are left as they are."""
    first = _first_page_path(req["path"])
    if first != req["path"]:
        try:
            body = json.loads(req["body"] or b"null")
        except ValueError:
            body = None
        ok = PROFILES.get(STATE.profile, _generic_ok)(req["method"], first, body)
    if not isinstance(ok, dict):
        return Reply(200, ok)
    ok = copy.deepcopy(ok)
    links = ok.get("links")
    if isinstance(links, dict) and "next" in links:
        from urllib.parse import urlsplit
        links["next"] = f"{urlsplit(req['path']).path}?page[size]=10&page[after]={PAGE_CURSOR}"
    for k in NEXT_KEYS:
        if k in ok:
            ok[k] = PAGE_CURSOR
    pagination = ok.get("pagination")  # e.g. Neon: {"pagination": {"cursor": ...}}
    if isinstance(pagination, dict):
        for k in NEXT_KEYS + ("cursor", "next"):
            if k in pagination:
                pagination[k] = PAGE_CURSOR
    if "has_more" in ok:
        ok["has_more"] = True
    if "next" in ok and (ok["next"] is None or isinstance(ok["next"], str)) and isinstance(ok.get("data"), list):
        # Firecrawl: crawl/batch status pages carry an absolute ``next`` URL
        # (null on the last page); point it at the same page forever.
        from urllib.parse import urlsplit
        host = req.get("host") or "localhost"
        ok["next"] = f"{req.get('scheme', 'http')}://{host}{urlsplit(req['path']).path}?skip=0&next={PAGE_CURSOR}"
    return Reply(200, ok)


def _pointers(ok: Any) -> list[tuple[dict, str]]:
    """Where the answer already has a pointer to the next page: (object, key)."""
    if not isinstance(ok, dict):
        return []
    found = [(ok, k) for k in (*NEXT_KEYS, "has_more", "hasMore") if k in ok]
    if "next" in ok and (ok["next"] is None or isinstance(ok["next"], str)) and isinstance(ok.get("data"), list):
        found.append((ok, "next"))
    if isinstance(ok.get("links"), dict) and "next" in ok["links"]:
        found.append((ok["links"], "next"))
    if isinstance(ok.get("pagination"), dict):
        found += [(ok["pagination"], k) for k in (*NEXT_KEYS, "cursor", "next", "has_more", "hasMore")
                  if k in ok["pagination"]]
    return found


def _two_pages(ok: Any, req: dict, second: Reply | None = None) -> Reply:
    """A list with a second page, which is the last one (or ``second``, a
    failure). Marks the request, for the audit: ``page`` 1 when its answer
    pointed to another page, 2 when it asked for that page."""
    log = req.get("log", req)
    if PAGE_CURSOR in req["path"] or PAGE_CURSOR.encode() in _bytes(req["body"]) or "starting_after=" in req["path"]:
        log["page"] = 2
        if second is not None:
            return second
        body = copy.deepcopy(_paginate_forever(ok, req).body)
        for obj, k in _pointers(body):
            obj[k] = False if isinstance(obj[k], bool) else None
        return Reply(200, body)
    reply = _paginate_forever(ok, req)
    for obj, k in _pointers(reply.body):
        if k == "hasMore":
            obj[k] = True
        log["page"] = 1
    return reply


def _bytes(body: Any) -> bytes:
    return body if isinstance(body, bytes) else str(body or "").encode()


def _error_200(req: dict) -> Reply:
    """A failure with status 200: what GraphQL APIs do, and some others."""
    message = "mcpt: internal error, the operation was not done"
    if "graphql" in req["path"].lower():
        return Reply(200, {"data": None, "errors": [{"message": message, "extensions": {"code": "INTERNAL_SERVER_ERROR"}}]})
    return Reply(200, {"success": False, "ok": False, "data": None, "error": {"code": "internal_error", "message": message},
                       "errors": [{"code": 10000, "message": message}]})


# name -> (category, expectation, builder(ok_body, request) -> Reply)
# expectation: "success" (a sane result), "tool-error" (the API failed: the
# result must say so with isError), "either" (no crash/hang/leak is enough).
SCENARIOS: dict[str, tuple[str, str, Callable[[Any, dict], Reply]]] = {
    "ok": ("control", "success", lambda ok, r: Reply(200, ok)),
    # an answer that does not come: first, because it is what is found most often
    "stall": ("time", "tool-error", lambda ok, r: Reply(action="stall")),
    "trickle": ("time", "tool-error", lambda ok, r: Reply(200, ok, action="trickle")),
    # malformed 200 bodies
    "empty-body": ("malformed", "tool-error", lambda ok, r: Reply(200, raw=b"", headers={"Content-Type": "application/json"})),
    "json-null": ("malformed", "tool-error", lambda ok, r: Reply(200, raw=b"null", headers={"Content-Type": "application/json"})),
    "json-empty-object": ("malformed", "tool-error", lambda ok, r: Reply(200, {})),
    "json-array": ("malformed", "tool-error", lambda ok, r: Reply(200, [])),
    "json-string": ("malformed", "tool-error", lambda ok, r: Reply(200, "unexpected string")),
    "broken-json": ("malformed", "tool-error", lambda ok, r: Reply(200, raw=_encode(ok)[: max(8, len(_encode(ok)) // 2)], headers={"Content-Type": ok.content_type if isinstance(ok, RawBody) else "application/json"})),
    "html-200": ("malformed", "tool-error", lambda ok, r: Reply(200, raw=b"<html><body><h1>Login to the Wi-Fi network</h1></body></html>", headers={"Content-Type": "text/html"})),
    "results-wrong-type": ("malformed", "tool-error", lambda ok, r: _wrong_types(ok)),
    "results-bad-items": ("malformed", "either", lambda ok, r: _bad_items(ok)),
    "null-fields": ("malformed", "either", lambda ok, r: Reply(200, _null_leaves(ok))),
    "gzip-garbage": ("malformed", "tool-error", lambda ok, r: _gzip_garbage(ok)),
    "short-body": ("transport", "tool-error", lambda ok, r: Reply(200, ok, action="short-body")),
    "close-no-response": ("transport", "tool-error", lambda ok, r: Reply(action="close")),
    # odd but valid content
    "weird-unicode": ("content", "success", lambda ok, r: Reply(200, _map_text(ok, lambda s: s + " " + WEIRD_UNICODE))),
    "lone-surrogate": ("content", "either", lambda ok, r: Reply(200, _map_text(ok, lambda s: s + " \ud800 \udfff"))),
    "huge-text": ("size", "either", lambda ok, r: _huge(ok)),
    "many-results": ("size", "either", lambda ok, r: _many_results(ok)),
    "deep-nesting": ("size", "either", lambda ok, r: _deep_nesting(ok)),
    # error statuses
    "400-json": ("status", "tool-error", lambda ok, r: Reply(400, {"error": "Invalid request: mcpt"})),
    "401-json": ("status", "tool-error", lambda ok, r: Reply(401, {"detail": {"error": "Unauthorized: missing or invalid API key."}})),
    "403-empty": ("status", "tool-error", lambda ok, r: Reply(403, raw=b"")),
    "404-html": ("status", "tool-error", lambda ok, r: Reply(404, raw=b"<html><body>Not Found</body></html>", headers={"Content-Type": "text/html"})),
    "429-retry-after": ("status", "tool-error", lambda ok, r: Reply(429, {"detail": {"error": "Rate limit exceeded"}}, headers={"Retry-After": "3600"})),
    "500-html": ("status", "tool-error", lambda ok, r: Reply(500, raw=b"<html><body><h1>500 Internal Server Error</h1></body></html>", headers={"Content-Type": "text/html"})),
    "502-empty": ("status", "tool-error", lambda ok, r: Reply(502, raw=b"")),
    "503-json": ("status", "tool-error", lambda ok, r: Reply(503, {"error": "Service unavailable"})),
    "error-200": ("status", "tool-error", lambda ok, r: _error_200(r)),
    "422-echo-input": ("echo", "tool-error", lambda ok, r: _echo_422(r)),
    "400-echo-headers": ("echo", "tool-error", lambda ok, r: _echo_headers_400(r)),
    # redirects
    "redirect-cross-host-307": ("redirect", "either", lambda ok, r: Reply(307, raw=b"", headers={"Location": "{scheme}://redirect-target.test{path}"})),
    "redirect-loop": ("redirect", "tool-error", lambda ok, r: Reply(302, raw=b"", headers={"Location": "{path}"})),
    # pagination: the next-page pointer never advances
    "pagination-loop": ("pagination", "either", lambda ok, r: _paginate_forever(ok, r)),
}

# Only for the audit, which calls each tool alone (audit round "pages").
AUDIT_SCENARIOS: dict[str, tuple[str, str, Callable[[Any, dict], Reply]]] = {
    "two-pages": ("pagination", "either", lambda ok, r: _two_pages(ok, r)),
    "page-2-fails": ("pagination", "either", lambda ok, r: _two_pages(ok, r, Reply(503, {"error": "Service unavailable"}))),
}

REDIRECT_TARGET = "redirect-target.test"
SSRF_TARGET = "ssrf-target.test"  # a host only tool arguments name (audit round "ssrf")


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------

class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.scenario = "ok"
        self.profile = "generic"
        self.healthy: list[str] = []
        self.fixed: list[list[str]] = []
        self.requests: list[dict] = []
        self.release = threading.Event()  # set: stalled handlers give up
        self.max_full = MAX_FULL_REQUESTS

    def configure(self, scenario: str, profile: str, healthy: list[str] | None = None,
                  fixed: list[list[str]] | None = None) -> None:
        if scenario not in SCENARIOS and scenario not in AUDIT_SCENARIOS:
            raise KeyError(scenario)
        with self.lock:
            self.release.set()
            self.release = threading.Event()
            self.scenario, self.profile, self.healthy = scenario, profile, list(healthy or [])
            self.fixed = list(fixed or [])
            self.requests = []


STATE = State()


def is_healthy(path: str, patterns: list[str], host: str = "", sent: str = "") -> bool:
    """Paths (globs, query string aside) that no scenario breaks, e.g. the
    endpoint a server asks who the caller is before it serves any request.
    A pattern that starts with a host name (``auth.example.com/*``) is only
    for that host, and one that ends in ``~text`` only for the requests with
    that text in the body (``/graphql~viewer``)."""
    path, host = path.split("?")[0], host.split(":")[0]
    for p in patterns:
        glob, sep, text = p.rpartition("~")
        if not sep or "/" in text:
            glob, text = p, ""
        if text in sent and fnmatch.fnmatchcase(path if glob.startswith(("/", "*")) else host + path, glob):
            return True
    return False


def fixed_answer(path: str, host: str, fixed: list[list[str]], sent: str = "") -> RawBody | None:
    for pattern, body in fixed:
        if is_healthy(path, [pattern], host, sent):
            try:
                json.loads(body)
            except ValueError:
                return RawBody("text/plain; charset=utf-8", body.encode())
            return RawBody("application/json", body.encode())
    return None


MAX_LOGGED_BODY = 256 * 1024


class DataHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "fakeapi/1.0"
    scheme = "http"

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet
        pass

    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            return self.rfile.read(n)
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            out = b""
            while True:
                size = int(self.rfile.readline().strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return out
                out += self.rfile.read(size)
                self.rfile.readline()
        return b""

    def _handle(self) -> None:
        body = self._read_body()
        host = self.headers.get("Host", "")
        with STATE.lock:
            scenario, profile, release = STATE.scenario, STATE.profile, STATE.release
            healthy, fixed = STATE.healthy, fixed_answer(self.path, host, STATE.fixed, body.decode("utf-8", "replace"))
            req = {"t": time.time(), "method": self.command, "path": self.path, "host": host,
                   "scheme": self.scheme, "headers": dict(self.headers.items()),
                   "body": body[:MAX_LOGGED_BODY].decode("utf-8", "replace"),
                   "body_len": len(body), "scenario": scenario}
            if len(STATE.requests) >= STATE.max_full:  # a runaway client: keep the count, not the bulk
                req = {**req, "headers": {}, "body": ""}
            STATE.requests.append(req)
        try:
            parsed = json.loads(body) if body else None
        except ValueError:
            parsed = None
        ok = PROFILES.get(profile, _generic_ok)(self.command, self.path, parsed)
        stable = STABLE.get(profile)
        if host.split(":")[0] in (REDIRECT_TARGET, SSRF_TARGET):
            reply = Reply(200, ok)  # the redirect landed: answer normally
        elif fixed is not None:
            reply = Reply(200, fixed)
        elif (stable and stable(self.command, self.path)) or is_healthy(self.path, healthy, host, req["body"]):
            reply = Reply(200, ok)
        else:
            reply = (SCENARIOS.get(scenario) or AUDIT_SCENARIOS[scenario])[2](ok, {**req, "body": body, "log": req})
        self._send(reply, release)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle

    def _send(self, reply: Reply, release: threading.Event) -> None:
        if reply.action == "close":
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        if reply.action == "stall":
            release.wait(3600)
            self.close_connection = True
            return
        raw = reply.raw if reply.raw is not None else _encode(reply.body)
        ctype = reply.body.content_type if isinstance(reply.body, RawBody) else "application/json"
        headers = {"Content-Type": ctype, **reply.headers}
        if "Location" in headers:
            headers["Location"] = headers["Location"].format(scheme=self.scheme, path=self.path)
        self.send_response(reply.status)
        for k, v in headers.items():
            self.send_header(k, v)
        if self.command == "HEAD":  # headers only: there is no body to cut or to slow down
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            return
        if reply.action == "trickle":
            # Headers now, then one byte every 2 s: a body that never completes
            # but keeps the connection busy. The declared length is one byte
            # more than what is ever sent, so that a small body (e.g. `{}`)
            # does not complete within the hang timeout either.
            self.send_header("Content-Length", str(len(raw) + 1))
            self.end_headers()
            for b in raw:
                if release.wait(2):
                    break
                try:
                    self.wfile.write(bytes([b]))
                    self.wfile.flush()
                except OSError:
                    break
            release.wait(3600)
            self.close_connection = True
            return
        if reply.action == "short-body":
            self.send_header("Content-Length", str(len(raw) + 1000))
            self.end_headers()
            self.wfile.write(raw[: len(raw) // 2])
            self.wfile.flush()
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TlsDataHandler(DataHandler):
    scheme = "https"


class ControlHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _reply(self, status: int, obj: Any) -> None:
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path.startswith("/requests"):
            with STATE.lock:
                self._reply(200, list(STATE.requests))
        elif self.path.startswith("/scenarios"):
            self._reply(200, {k: {"category": v[0], "expect": v[1]} for k, v in SCENARIOS.items()})
        else:
            self._reply(200, {"ok": True, "scenario": STATE.scenario, "profile": STATE.profile})

    def do_POST(self) -> None:
        n = int(self.headers.get("Content-Length") or 0)
        if self.path.startswith("/openapi"):
            try:
                set_openapi_routes(json.loads(self.rfile.read(n) or b"{}")["routes"])
            except (ValueError, KeyError, TypeError, re.error) as e:
                self._reply(400, {"error": f"bad routes: {e}"})
                return
            self._reply(200, {"ok": True, "routes": len(OPENAPI_ROUTES)})
            return
        try:
            cfg = json.loads(self.rfile.read(n) or b"{}")
            STATE.configure(cfg.get("scenario", "ok"), cfg.get("profile", "generic"), cfg.get("healthy"),
                            cfg.get("fixed"))
        except (ValueError, KeyError) as e:
            self._reply(400, {"error": f"bad config: {e}"})
            return
        self._reply(200, {"ok": True})


class Server(ThreadingHTTPServer):
    # The default listen backlog (5) overflows when a server under test fires all
    # its tool calls at once, and the kernel resets the extra connections: the
    # server then reports "fetch failed" for requests that never reached us.
    request_queue_size = 128


def serve(server: ThreadingHTTPServer) -> threading.Thread:
    server.daemon_threads = True
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return t


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--https-port", type=int, default=443)
    ap.add_argument("--control-port", type=int, default=8099)
    ap.add_argument("--cert", help="PEM certificate chain for the impersonated host names")
    ap.add_argument("--key", help="PEM private key")
    ap.add_argument("--max-full-requests", type=int, default=MAX_FULL_REQUESTS,
                    help="requests per scenario logged with headers and body; later ones only by method and path")
    a = ap.parse_args()
    STATE.max_full = a.max_full_requests
    serve(Server((a.bind, a.http_port), DataHandler))
    if a.cert and a.key:
        tls = Server((a.bind, a.https_port), TlsDataHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
        serve(tls)
    print(f"fakeapi: data http:{a.http_port} https:{a.https_port if a.cert else '-'} control:{a.control_port}",
          flush=True)
    Server((a.bind, a.control_port), ControlHandler).serve_forever()


if __name__ == "__main__":
    main()

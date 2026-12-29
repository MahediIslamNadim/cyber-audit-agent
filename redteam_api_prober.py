"""RT-16: Web API & AuthZ Security Prober (OWASP API Top 10 Evaluator).

Provides a zero-external-binary, non-destructive OWASP API Security Top 10
(2023) analyzer for authorized Red Teaming and continuous self-auditing:
- OpenAPI 3.x / FastAPI schema security audit (API1 BOLA, API2 Auth, API3
  Mass Assignment, API4 Resource Consumption, API5 BFLA).
- HTTP response & header posture evaluator (CORS wildcard+credentials,
  missing HSTS/CSP/X-Frame-Options/X-Content-Type-Options, banner/stack-trace
  leakage).
- Differential AuthZ evaluator (compares unauthenticated / low-privilege vs.
  authorized responses to detect BOLA/IDOR and BFLA without destructive writes).
- Safe SQLite persistence (WAL mode, static parameterized SQL) and summary
  reporting.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from collections.abc import Iterable
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import database

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
VALID_STATUSES = ("open", "mitigated", "false_positive", "accepted_risk")

STATE_CHANGING_METHODS = {"post", "put", "patch", "delete"}
PRIVILEGED_PATH_HINTS = (
    "/admin",
    "/system",
    "/config",
    "/actions",
    "/approve",
    "/users",
    "/roles",
    "/apply-update",
    "/rules/create",
)
PUBLIC_EXEMPT_PATHS = {"/health", "/login", "/api/auth/login", "/api/auth/logout"}
MASS_ASSIGNMENT_SENSITIVE_FIELDS = {
    "role",
    "roles",
    "is_admin",
    "is_superuser",
    "permissions",
    "scopes",
    "password_hash",
    "verified",
    "owner_id",
}
OBJECT_ID_PARAM_RE = re.compile(r"\{([a-zA-Z0-9_]*id)\}")

LEAKAGE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("sql_error", re.compile(r"(?i)(?:sqlite3\.OperationalError|SQLSTATE\[|syntax error at or near|mysql_fetch)")),
    ("internal_path", re.compile(r"(?:/home/[a-z0-9_.-]+/|/root/|/var/www/|C:\\\\Users\\\\)")),
]

REQUIRED_SECURITY_HEADERS: list[tuple[str, str, str, str]] = [
    (
        "strict-transport-security",
        "Missing Strict-Transport-Security (HSTS) Header",
        "MEDIUM",
        "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` in Nginx or FastAPI middleware.",
    ),
    (
        "content-security-policy",
        "Missing Content-Security-Policy (CSP) Header",
        "MEDIUM",
        "Configure a restrictive `Content-Security-Policy` header to mitigate XSS and script injection.",
    ),
    (
        "x-content-type-options",
        "Missing X-Content-Type-Options Header",
        "LOW",
        "Set `X-Content-Type-Options: nosniff` on all HTTP responses.",
    ),
    (
        "x-frame-options",
        "Missing X-Frame-Options Clickjacking Guard",
        "LOW",
        "Set `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`).",
    ),
]


@contextmanager
def _get_conn() -> Iterable[sqlite3.Connection]:
    conn = sqlite3.connect(database.DB_NAME, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_api_prober_db() -> None:
    """Initialize SQLite tables for OWASP API probe runs and deduplicated findings."""
    with _get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_probe_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                target_label TEXT NOT NULL,
                mode TEXT NOT NULL,
                endpoints_checked INTEGER NOT NULL DEFAULT 0,
                findings_total INTEGER NOT NULL DEFAULT 0,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_probe_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                rule_id TEXT NOT NULL,
                owasp_category TEXT NOT NULL,
                mitre_technique TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                method TEXT NOT NULL DEFAULT 'GET',
                evidence TEXT NOT NULL DEFAULT '',
                remediation TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                occurrences INTEGER NOT NULL DEFAULT 1,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'prober'
            )
            """
        )


def _make_fingerprint(rule_id: str, method: str, endpoint: str) -> str:
    raw = f"{rule_id}|{method.upper()}|{endpoint}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _make_finding(
    *,
    rule_id: str,
    owasp_category: str,
    mitre_technique: str,
    severity: str,
    title: str,
    endpoint: str,
    method: str,
    evidence: str,
    remediation: str,
) -> dict[str, Any]:
    return {
        "fingerprint": _make_fingerprint(rule_id, method, endpoint),
        "rule_id": rule_id,
        "owasp_category": owasp_category,
        "mitre_technique": mitre_technique,
        "severity": severity,
        "title": title,
        "endpoint": endpoint,
        "method": method.upper(),
        "evidence": evidence[:500],
        "remediation": remediation,
    }


def _count_by_severity(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.get("severity", "MEDIUM")
        if sev in counts:
            counts[sev] += 1
    return counts


def _resolve_schema_properties(
    schema: dict[str, Any],
    components: dict[str, Any],
) -> set[str]:
    """Extract top-level property names from a JSON Schema or $ref component."""
    if not isinstance(schema, dict):
        return set()
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
        ref_name = ref.rsplit("/", 1)[-1]
        target = components.get("schemas", {}).get(ref_name, {})
        if isinstance(target, dict):
            return set((target.get("properties") or {}).keys())
    return set((schema.get("properties") or {}).keys())


def audit_openapi_schema(
    openapi_doc: dict[str, Any],
    *,
    target_label: str = "openapi_schema",
) -> dict[str, Any]:
    """Analyze an OpenAPI 3.x specification for OWASP API Top 10 weaknesses."""
    if not isinstance(openapi_doc, dict):
        raise TypeError("OpenAPI document must be a JSON object.")
    paths_obj = openapi_doc.get("paths")
    if not isinstance(paths_obj, dict):
        raise TypeError("Invalid OpenAPI document: missing 'paths' object.")

    global_security = openapi_doc.get("security") or []
    components = openapi_doc.get("components") or {}
    findings: list[dict[str, Any]] = []
    endpoints_checked = 0

    for path, path_item in sorted(openapi_doc["paths"].items()):
        if not isinstance(path_item, dict):
            continue
        for method, operation in sorted(path_item.items()):
            method_low = method.lower()
            if method_low not in {"get", "post", "put", "patch", "delete"}:
                continue
            if not isinstance(operation, dict):
                continue

            endpoints_checked += 1
            op_security = operation.get("security")
            has_security = bool(op_security) if op_security is not None else bool(global_security)
            params = operation.get("parameters") or []

            # 1. API2: Unauthenticated state-changing endpoint
            if (
                method_low in STATE_CHANGING_METHODS
                and path not in PUBLIC_EXEMPT_PATHS
                and not has_security
            ):
                findings.append(
                    _make_finding(
                        rule_id="api2_unauthenticated_mutation",
                        owasp_category="API2:2023-Broken-Authentication",
                        mitre_technique="T1190",
                        severity="HIGH",
                        title=f"Unauthenticated State-Changing Endpoint ({method.upper()} {path})",
                        endpoint=path,
                        method=method,
                        evidence="No OpenAPI security requirement declared on state-changing route.",
                        remediation="Attach JWT/OAuth2 authentication dependency (e.g., `Depends(require_auth)`) and document it in OpenAPI security schemes.",
                    )
                )

            # 2. API5: Privileged / Admin route without explicit auth or RBAC scopes
            is_priv_path = any(hint in path.lower() for hint in PRIVILEGED_PATH_HINTS)
            if is_priv_path and not has_security:
                findings.append(
                    _make_finding(
                        rule_id="api5_unprotected_privileged_route",
                        owasp_category="API5:2023-BFLA",
                        mitre_technique="T1078",
                        severity="CRITICAL",
                        title=f"Privileged Endpoint Missing Auth/RBAC Declaration ({method.upper()} {path})",
                        endpoint=path,
                        method=method,
                        evidence=f"Privileged path '{path}' has no security scheme declared.",
                        remediation="Enforce strict role-based access control (admin role check) and require bearer authentication.",
                    )
                )

            # 3. API1: Object-ID route parameter (BOLA / IDOR surface)
            id_matches = OBJECT_ID_PARAM_RE.findall(path)
            if id_matches and not has_security:
                findings.append(
                    _make_finding(
                        rule_id="api1_bola_unauthenticated_object_id",
                        owasp_category="API1:2023-BOLA",
                        mitre_technique="T1190",
                        severity="HIGH",
                        title=f"Object-ID Route Exposed Without Auth ({method.upper()} {path})",
                        endpoint=path,
                        method=method,
                        evidence=f"Path parameter(s) {id_matches} exposed without declared auth.",
                        remediation="Verify object ownership and caller permissions server-side on every object-ID lookup.",
                    )
                )

            # 4. API3: Mass Assignment sensitive fields in request body
            req_body = operation.get("requestBody") or {}
            content = req_body.get("content") or {}
            json_media = content.get("application/json") or {}
            body_props = _resolve_schema_properties(json_media.get("schema") or {}, components)
            risky_fields = sorted(
                prop for prop in body_props if prop.lower() in MASS_ASSIGNMENT_SENSITIVE_FIELDS
            )
            if risky_fields and method_low in {"post", "put", "patch"}:
                findings.append(
                    _make_finding(
                        rule_id="api3_mass_assignment_risk",
                        owasp_category="API3:2023-BOPLA-Mass-Assignment",
                        mitre_technique="T1078",
                        severity="HIGH",
                        title=f"Potential Mass Assignment on Sensitive Fields ({method.upper()} {path})",
                        endpoint=path,
                        method=method,
                        evidence=f"Request body accepts sensitive properties: {', '.join(risky_fields)}",
                        remediation="Use dedicated Pydantic input DTOs that explicitly exclude privileged fields (`role`, `is_admin`, `permissions`).",
                    )
                )

            # 5. API4: Unbounded list/collection GET endpoint without limit/pagination param
            if method_low == "get" and path.rstrip("/").endswith(
                ("issues", "findings", "logs", "actions", "users", "events", "patterns")
            ):
                param_names = {
                    str(p.get("name", "")).lower()
                    for p in params
                    if isinstance(p, dict)
                }
                if not param_names.intersection({"limit", "page", "page_size", "per_page", "offset"}):
                    findings.append(
                        _make_finding(
                            rule_id="api4_unbounded_collection",
                            owasp_category="API4:2023-Unrestricted-Resource-Consumption",
                            mitre_technique="T1499",
                            severity="LOW",
                            title=f"Collection Endpoint Without Explicit Pagination Parameter ({path})",
                            endpoint=path,
                            method=method,
                            evidence="No `limit`/`page`/`offset` query parameter declared in OpenAPI schema.",
                            remediation="Add bounded `limit` (e.g., `le=200`) and pagination parameters to prevent large-response DoS.",
                        )
                    )

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["endpoint"], f["rule_id"]))
    return {
        "target_label": target_label,
        "mode": "openapi_schema_audit",
        "endpoints_checked": endpoints_checked,
        "findings_total": len(findings),
        "severity_counts": _count_by_severity(findings),
        "findings": findings,
    }


def evaluate_http_probe(
    *,
    url: str,
    method: str = "GET",
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    body: str = "",
    origin_sent: str | None = None,
    unauth_status_code: int | None = None,
    low_priv_status_code: int | None = None,
    is_privileged_endpoint: bool = False,
) -> list[dict[str, Any]]:
    """Evaluate a captured HTTP probe response for OWASP API Top 10 & header flaws."""
    parsed = urlparse(url)
    endpoint = parsed.path or "/"
    norm_headers = {k.lower(): v for k, v in (headers or {}).items()}
    findings: list[dict[str, Any]] = []

    # 1. API8: CORS Wildcard / Reflected Origin with Credentials
    acao = norm_headers.get("access-control-allow-origin", "").strip()
    acac = norm_headers.get("access-control-allow-credentials", "").strip().lower()
    if acac == "true" and (acao == "*" or (origin_sent and acao == origin_sent)):
        findings.append(
            _make_finding(
                rule_id="api8_cors_credentials_misconfig",
                owasp_category="API8:2023-Security-Misconfiguration",
                mitre_technique="T1189",
                severity="CRITICAL",
                title="Insecure CORS Policy Allowing Arbitrary Origin With Credentials",
                endpoint=endpoint,
                method=method,
                evidence=f"Access-Control-Allow-Origin={acao}, Access-Control-Allow-Credentials=true",
                remediation="Restrict `Access-Control-Allow-Origin` to an explicit trusted allowlist; never combine wildcard/reflected origins with `Allow-Credentials: true`.",
            )
        )

    # 2. API8: Missing security headers
    for hdr_key, title, severity, remediation in REQUIRED_SECURITY_HEADERS:
        if hdr_key == "strict-transport-security" and parsed.scheme != "https":
            continue
        if hdr_key not in norm_headers:
            findings.append(
                _make_finding(
                    rule_id=f"api8_missing_{hdr_key.replace('-', '_')}",
                    owasp_category="API8:2023-Security-Misconfiguration",
                    mitre_technique="T1190",
                    severity=severity,
                    title=title,
                    endpoint=endpoint,
                    method=method,
                    evidence=f"Response from {endpoint} omitted `{hdr_key}` header.",
                    remediation=remediation,
                )
            )

    # 3. API8: Verbose stack trace / SQL error / internal path leakage
    for leak_name, pattern in LEAKAGE_PATTERNS:
        if pattern.search(body or ""):
            findings.append(
                _make_finding(
                    rule_id=f"api8_info_leak_{leak_name}",
                    owasp_category="API8:2023-Security-Misconfiguration",
                    mitre_technique="T1592",
                    severity="HIGH",
                    title=f"Verbose Internal Error / Path Leakage ({leak_name})",
                    endpoint=endpoint,
                    method=method,
                    evidence=f"Response body matched internal disclosure pattern `{leak_name}` (HTTP {status_code}).",
                    remediation="Return generic JSON error messages in production and log stack traces only server-side.",
                )
            )

    # 4. API2 / API1: Differential unauthenticated access check
    if unauth_status_code is not None and 200 <= unauth_status_code < 300:
        findings.append(
            _make_finding(
                rule_id="api2_unauth_access_confirmed",
                owasp_category="API2:2023-Broken-Authentication",
                mitre_technique="T1190",
                severity="CRITICAL",
                title=f"Protected Endpoint Accessible Without Authentication ({method.upper()} {endpoint})",
                endpoint=endpoint,
                method=method,
                evidence=f"Unauthenticated probe returned HTTP {unauth_status_code}.",
                remediation="Enforce mandatory authentication middleware and fail closed with HTTP 401.",
            )
        )

    # 5. API5: Differential BFLA check (low-privilege user succeeds on privileged endpoint)
    if (
        is_privileged_endpoint
        and low_priv_status_code is not None
        and 200 <= low_priv_status_code < 300
    ):
        findings.append(
            _make_finding(
                rule_id="api5_bfla_confirmed",
                owasp_category="API5:2023-BFLA",
                mitre_technique="T1078",
                severity="CRITICAL",
                title=f"Broken Function Level Authorization on Privileged Route ({method.upper()} {endpoint})",
                endpoint=endpoint,
                method=method,
                evidence=f"Low-privilege probe succeeded with HTTP {low_priv_status_code}.",
                remediation="Enforce explicit admin/role authorization checks on every privileged endpoint and return HTTP 403 for non-admin roles.",
            )
        )

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["rule_id"]))
    return findings


def persist_api_probe_run(
    *,
    target_label: str,
    mode: str,
    endpoints_checked: int,
    findings: list[dict[str, Any]],
    actor: str = "system",
) -> dict[str, Any]:
    """Persist probe run metadata and deduplicated OWASP API findings to SQLite."""
    init_api_prober_db()
    now = datetime.now(UTC).isoformat()
    counts = _count_by_severity(findings)

    with _get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO api_probe_runs
                (created_at, target_label, mode, endpoints_checked, findings_total,
                 critical_count, high_count, medium_count, actor)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                target_label,
                mode,
                int(endpoints_checked),
                len(findings),
                counts["CRITICAL"],
                counts["HIGH"],
                counts["MEDIUM"],
                actor,
            ),
        )
        run_id = cur.lastrowid

        for f in findings:
            existing = conn.execute(
                "SELECT id, occurrences FROM api_probe_findings WHERE fingerprint = ?",
                (f["fingerprint"],),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE api_probe_findings
                    SET occurrences = ?, last_seen = ?, evidence = ?
                    WHERE id = ?
                    """,
                    (
                        int(existing["occurrences"]) + 1,
                        now,
                        f["evidence"],
                        existing["id"],
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO api_probe_findings
                        (fingerprint, rule_id, owasp_category, mitre_technique,
                         severity, title, endpoint, method, evidence, remediation,
                         status, occurrences, first_seen, last_seen, updated_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 1, ?, ?, ?)
                    """,
                    (
                        f["fingerprint"],
                        f["rule_id"],
                        f["owasp_category"],
                        f["mitre_technique"],
                        f["severity"],
                        f["title"],
                        f["endpoint"],
                        f["method"],
                        f["evidence"],
                        f["remediation"],
                        now,
                        now,
                        actor,
                    ),
                )

    return {
        "run_id": run_id,
        "created_at": now,
        "target_label": target_label,
        "mode": mode,
        "endpoints_checked": endpoints_checked,
        "findings_total": len(findings),
        "severity_counts": counts,
        "findings": findings,
    }


def list_api_probe_findings(
    *,
    status_filter: str | None = None,
    severity_filter: str | None = None,
    owasp_category: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """List persisted OWASP API findings using static parameterized SQL."""
    init_api_prober_db()
    status_param: str | None = None
    severity_param: str | None = None
    owasp_param: str | None = (owasp_category or "").strip() or None

    if status_filter:
        if status_filter not in VALID_STATUSES:
            raise ValueError(f"Invalid status_filter: {status_filter}")
        status_param = status_filter
    if severity_filter:
        sev = severity_filter.upper()
        if sev not in SEVERITY_RANK:
            raise ValueError(f"Invalid severity_filter: {severity_filter}")
        severity_param = sev

    safe_limit = max(1, min(int(limit), 200))
    with _get_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM api_probe_findings
            WHERE (? IS NULL OR status = ?)
              AND (? IS NULL OR severity = ?)
              AND (? IS NULL OR owasp_category = ?)
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 1
                    ELSE 0
                END DESC,
                last_seen DESC
            LIMIT ?
            """,
            (
                status_param,
                status_param,
                severity_param,
                severity_param,
                owasp_param,
                owasp_param,
                safe_limit,
            ),
        ).fetchall()
    return [dict(r) for r in rows]


def update_api_probe_finding_status(
    finding_id: int,
    new_status: str,
    actor: str = "admin",
) -> bool:
    """Update triage status for an API probe finding."""
    if new_status not in VALID_STATUSES:
        raise ValueError(f"Status must be one of: {', '.join(VALID_STATUSES)}")
    init_api_prober_db()
    now = datetime.now(UTC).isoformat()
    with _get_conn() as conn:
        cur = conn.execute(
            """
            UPDATE api_probe_findings
            SET status = ?, updated_by = ?, last_seen = ?
            WHERE id = ?
            """,
            (new_status, actor, now, int(finding_id)),
        )
        return cur.rowcount > 0


def get_api_probe_summary() -> dict[str, Any]:
    """Return aggregate OWASP API Top 10 posture metrics and recent runs."""
    init_api_prober_db()
    with _get_conn() as conn:
        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM api_probe_findings GROUP BY status"
        ).fetchall()
        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM api_probe_findings WHERE status = 'open' GROUP BY severity"
        ).fetchall()
        owasp_rows = conn.execute(
            "SELECT owasp_category, COUNT(*) AS cnt FROM api_probe_findings WHERE status = 'open' GROUP BY owasp_category"
        ).fetchall()
        recent_runs = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM api_probe_runs ORDER BY id DESC LIMIT 10"
            ).fetchall()
        ]

    by_status = {s: 0 for s in VALID_STATUSES}
    for r in status_rows:
        by_status[r["status"]] = int(r["cnt"])

    open_by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for r in sev_rows:
        if r["severity"] in open_by_severity:
            open_by_severity[r["severity"]] = int(r["cnt"])

    open_by_owasp = {r["owasp_category"]: int(r["cnt"]) for r in owasp_rows}

    return {
        "total_tracked": sum(by_status.values()),
        "by_status": by_status,
        "open_by_severity": open_by_severity,
        "open_by_owasp": open_by_owasp,
        "recent_runs": recent_runs,
    }

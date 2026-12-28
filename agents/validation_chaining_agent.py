"""Safe Vulnerability Control Verifier & Attack Path Chaining Agent (RT-4).

Provides strictly non-destructive, read-only HTTP control verification with
fail-closed scope/SSRF guardrails, plus multi-step defensive attack path
chaining and chokepoint remediation analysis.
"""

from __future__ import annotations

import ipaddress
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from agents.base import BaseAgent
from event_bus import event_bus

MAX_BODY_BYTES = 65536
DEFAULT_TIMEOUT_SECONDS = 5.0
ALLOWED_SCHEMES = {"http", "https"}
SUPPORTED_CHECK_TYPES = (
    "missing_security_headers",
    "cors_misconfiguration",
    "insecure_cookie_flags",
    "exposed_sensitive_endpoint",
    "http_methods_exposure",
)
ALLOWED_DIAGNOSTIC_PATHS = (
    "/robots.txt",
    "/.well-known/security.txt",
    "/openapi.json",
    "/swagger.json",
    "/metrics",
    "/health",
    "/.env",
    "/.git/HEAD",
)

_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure IMDS & IPv4 link-local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),  # Unspecified
    ipaddress.ip_network("::/128"),  # IPv6 unspecified
)

_REQUIRED_SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
)


def _parse_env_list(var_name: str) -> List[str]:
    raw = os.getenv(var_name, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _is_blocked_ip(host: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return any(ip_obj in net for net in _BLOCKED_NETWORKS)


def _host_matches_rule(host: str, rule: str) -> bool:
    host_l = host.strip().lower().strip("[]")
    rule_l = rule.strip().lower()
    if not rule_l:
        return False

    # Strip scheme/path if user supplied a URL in allowlist/denylist
    if "://" in rule_l:
        parsed_rule = urllib.parse.urlparse(rule_l)
        rule_l = (parsed_rule.hostname or "").lower()
    elif "/" in rule_l and not any(ch.isdigit() for ch in rule_l.split("/", 1)[1]):
        rule_l = rule_l.split("/", 1)[0]

    # CIDR or exact IP match
    try:
        host_ip = ipaddress.ip_address(host_l)
        if "/" in rule_l:
            return host_ip in ipaddress.ip_network(rule_l, strict=False)
        return host_ip == ipaddress.ip_address(rule_l.strip("[]"))
    except ValueError:
        pass

    # Wildcard domain match with anti-spoofing boundary (*.example.com)
    if rule_l.startswith("*."):
        suffix = rule_l[1:]  # ".example.com"
        return host_l.endswith(suffix) and len(host_l) > len(suffix)

    return host_l == rule_l


def authorize_validation_target(
    target: str,
    allowed_targets: Optional[Sequence[str]] = None,
    excluded_targets: Optional[Sequence[str]] = None,
) -> Tuple[bool, str, str]:
    """Fail-closed authorization & SSRF guardrail for control verification."""
    if not isinstance(target, str) or not target.strip():
        return False, "Target URL must be a non-empty string.", ""

    parsed = urllib.parse.urlparse(target.strip())
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return False, f"Unsupported URL scheme '{parsed.scheme}'; only http/https allowed.", ""

    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Target URL is missing a valid hostname.", ""

    if host in {"metadata.google.internal", "metadata"} or _is_blocked_ip(host):
        return False, f"Target host '{host}' is blocked by SSRF/cloud-metadata policy.", ""

    # Optional integration with RT-1 scope_guard if installed on the branch
    try:
        import scope_guard  # type: ignore

        if hasattr(scope_guard, "check_target_in_scope"):
            decision = scope_guard.check_target_in_scope(target)
            if isinstance(decision, dict) and not decision.get("allowed", False):
                return False, str(decision.get("reason", "Blocked by scope_guard.")), ""
    except ImportError:
        pass

    allowlist = list(allowed_targets) if allowed_targets is not None else _parse_env_list(
        "REDTEAM_ALLOWED_TARGETS"
    )
    denylist = list(excluded_targets) if excluded_targets is not None else _parse_env_list(
        "REDTEAM_EXCLUDED_TARGETS"
    )

    # Deny always wins
    for deny_rule in denylist:
        if _host_matches_rule(host, deny_rule):
            return False, f"Target host '{host}' matches excluded rule '{deny_rule}'.", ""

    if not allowlist:
        return (
            False,
            "Fail-closed: no allowed targets configured (provide allowed_targets or REDTEAM_ALLOWED_TARGETS).",
            "",
        )

    if not any(_host_matches_rule(host, rule) for rule in allowlist):
        return False, f"Target host '{host}' is outside the authorized scope allowlist.", ""

    normalized = parsed.geturl()
    return True, "Authorized within scope.", normalized


@dataclass
class ValidationResult:
    check_type: str
    target: str
    status: str  # CONFIRMED | NOT_REPRODUCED | INCONCLUSIVE | BLOCKED
    severity: str
    summary: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _safe_http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> Tuple[int, Dict[str, str], List[str], bytes]:
    """Perform a bounded, read-only HTTP request using Python stdlib urllib."""
    req_headers = {"User-Agent": "CyberAuditAgent-ControlVerifier/1.0"}
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
            status_code = int(getattr(resp, "status", 200))
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            body = resp.read(MAX_BODY_BYTES) if method != "HEAD" else b""
            return status_code, raw_headers, set_cookies, body
    except urllib.error.HTTPError as err:
        raw_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        set_cookies = err.headers.get_all("Set-Cookie") if err.headers else []
        body = err.read(MAX_BODY_BYTES) if method != "HEAD" else b""
        return int(err.code), raw_headers, set_cookies or [], body


def verify_finding_controls(
    target: str,
    check_type: str,
    *,
    allowed_targets: Optional[Sequence[str]] = None,
    excluded_targets: Optional[Sequence[str]] = None,
    diagnostic_path: str = "/.env",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> ValidationResult:
    """Execute a strictly non-destructive control verification check."""
    if check_type not in SUPPORTED_CHECK_TYPES:
        raise ValueError(
            f"Unsupported check_type '{check_type}'. Supported: {', '.join(SUPPORTED_CHECK_TYPES)}."
        )

    allowed, reason, normalized_url = authorize_validation_target(
        target,
        allowed_targets=allowed_targets,
        excluded_targets=excluded_targets,
    )
    if not allowed:
        return ValidationResult(
            check_type=check_type,
            target=target,
            status="BLOCKED",
            severity="INFO",
            summary=reason,
            evidence={"blocked_reason": reason},
        )

    try:
        if check_type == "missing_security_headers":
            status_code, headers, _, _ = _safe_http_request(
                normalized_url, method="GET", timeout=timeout
            )
            missing = [h for h in _REQUIRED_SECURITY_HEADERS if h not in headers]
            if missing:
                return ValidationResult(
                    check_type=check_type,
                    target=normalized_url,
                    status="CONFIRMED",
                    severity="MEDIUM",
                    summary=f"Missing {len(missing)} security header(s): {', '.join(missing)}.",
                    evidence={"http_status": status_code, "missing_headers": missing},
                    remediation="Configure HSTS, Content-Security-Policy, X-Frame-Options, and X-Content-Type-Options at Nginx or FastAPI middleware.",
                )
            return ValidationResult(
                check_type=check_type,
                target=normalized_url,
                status="NOT_REPRODUCED",
                severity="INFO",
                summary="All baseline security headers are present.",
                evidence={"http_status": status_code, "missing_headers": []},
            )

        if check_type == "cors_misconfiguration":
            probe_origin = "https://untrusted-audit-check.invalid"
            status_code, headers, _, _ = _safe_http_request(
                normalized_url,
                method="GET",
                headers={"Origin": probe_origin},
                timeout=timeout,
            )
            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "").lower()
            reflected = acao.strip() == probe_origin
            wildcard_with_creds = acao.strip() == "*" and acac == "true"
            wildcard_only = acao.strip() == "*"

            if reflected or wildcard_with_creds:
                return ValidationResult(
                    check_type=check_type,
                    target=normalized_url,
                    status="CONFIRMED",
                    severity="HIGH",
                    summary="Permissive CORS policy reflects untrusted Origin or combines wildcard with credentials.",
                    evidence={
                        "http_status": status_code,
                        "access_control_allow_origin": acao,
                        "access_control_allow_credentials": acac,
                    },
                    remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and disable credentials for wildcard origins.",
                )
            if wildcard_only:
                return ValidationResult(
                    check_type=check_type,
                    target=normalized_url,
                    status="CONFIRMED",
                    severity="LOW",
                    summary="Wildcard Access-Control-Allow-Origin (*) observed.",
                    evidence={
                        "http_status": status_code,
                        "access_control_allow_origin": acao,
                    },
                    remediation="Limit CORS origins to trusted frontends if sensitive data is served.",
                )
            return ValidationResult(
                check_type=check_type,
                target=normalized_url,
                status="NOT_REPRODUCED",
                severity="INFO",
                summary="CORS did not reflect untrusted origin or expose wildcard access.",
                evidence={"http_status": status_code, "access_control_allow_origin": acao},
            )

        if check_type == "insecure_cookie_flags":
            status_code, _, set_cookies, _ = _safe_http_request(
                normalized_url, method="GET", timeout=timeout
            )
            weak_cookies: List[Dict[str, Any]] = []
            for raw_cookie in set_cookies:
                cookie_name = raw_cookie.split("=", 1)[0].strip()
                lower_cookie = raw_cookie.lower()
                missing_flags = []
                if "httponly" not in lower_cookie:
                    missing_flags.append("HttpOnly")
                if "secure" not in lower_cookie:
                    missing_flags.append("Secure")
                if "samesite" not in lower_cookie:
                    missing_flags.append("SameSite")
                if missing_flags:
                    weak_cookies.append(
                        {"cookie_name": cookie_name, "missing_flags": missing_flags}
                    )

            if weak_cookies:
                return ValidationResult(
                    check_type=check_type,
                    target=normalized_url,
                    status="CONFIRMED",
                    severity="MEDIUM",
                    summary=f"{len(weak_cookies)} cookie(s) missing security attributes.",
                    evidence={"http_status": status_code, "weak_cookies": weak_cookies},
                    remediation="Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all session cookies.",
                )
            return ValidationResult(
                check_type=check_type,
                target=normalized_url,
                status="NOT_REPRODUCED",
                severity="INFO",
                summary="No insecure Set-Cookie headers detected.",
                evidence={"http_status": status_code, "cookies_checked": len(set_cookies)},
            )

        if check_type == "exposed_sensitive_endpoint":
            if diagnostic_path not in ALLOWED_DIAGNOSTIC_PATHS:
                raise ValueError(
                    f"diagnostic_path '{diagnostic_path}' is not in the safe allowlist."
                )
            parsed = urllib.parse.urlparse(normalized_url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            probe_url = urllib.parse.urljoin(base_url, diagnostic_path)
            status_code, headers, _, body = _safe_http_request(
                probe_url, method="GET", timeout=timeout
            )
            content_type = headers.get("content-type", "").lower()
            is_html_fallback = "text/html" in content_type and b"<html" in body[:512].lower()

            # Never log or return raw secret body content—record redacted metadata only
            if status_code == 200 and len(body) > 0 and not is_html_fallback:
                sev = "HIGH" if diagnostic_path in {"/.env", "/.git/HEAD"} else "MEDIUM"
                return ValidationResult(
                    check_type=check_type,
                    target=probe_url,
                    status="CONFIRMED",
                    severity=sev,
                    summary=f"Diagnostic endpoint '{diagnostic_path}' returned HTTP 200 ({len(body)} bytes, body redacted).",
                    evidence={
                        "http_status": status_code,
                        "path": diagnostic_path,
                        "content_type": content_type,
                        "body_bytes": len(body),
                        "body_redacted": True,
                    },
                    remediation=f"Block external access to '{diagnostic_path}' via Nginx/web server rules and rotate any exposed secrets.",
                )
            return ValidationResult(
                check_type=check_type,
                target=probe_url,
                status="NOT_REPRODUCED",
                severity="INFO",
                summary=f"Diagnostic endpoint '{diagnostic_path}' is not exposed (HTTP {status_code}).",
                evidence={"http_status": status_code, "path": diagnostic_path},
            )

        # http_methods_exposure
        status_code, headers, _, _ = _safe_http_request(
            normalized_url, method="OPTIONS", timeout=timeout
        )
        allow_header = headers.get("allow", "")
        advertised = [m.strip().upper() for m in allow_header.split(",") if m.strip()]
        risky_methods = [m for m in advertised if m in {"TRACE", "TRACK", "PUT", "DELETE"}]
        if risky_methods:
            return ValidationResult(
                check_type=check_type,
                target=normalized_url,
                status="CONFIRMED",
                severity="MEDIUM",
                summary=f"Risky HTTP method(s) advertised via OPTIONS: {', '.join(risky_methods)}.",
                evidence={
                    "http_status": status_code,
                    "advertised_methods": advertised,
                    "risky_methods": risky_methods,
                },
                remediation="Disable TRACE/TRACK and restrict PUT/DELETE methods to authenticated, authorized routes.",
            )
        return ValidationResult(
            check_type=check_type,
            target=normalized_url,
            status="NOT_REPRODUCED",
            severity="INFO",
            summary="No risky HTTP methods advertised in OPTIONS response.",
            evidence={"http_status": status_code, "advertised_methods": advertised},
        )
    except Exception as exc:
        return ValidationResult(
            check_type=check_type,
            target=normalized_url,
            status="INCONCLUSIVE",
            severity="INFO",
            summary=f"Control verification could not complete: {exc}",
            evidence={"error": str(exc)},
        )


# --- Defensive Attack Path Chaining Engine ---

@dataclass(frozen=True)
class _ChainTemplate:
    chain_id: str
    name: str
    kill_chain_stages: Tuple[str, ...]
    stage_a_keywords: Tuple[str, ...]
    stage_b_keywords: Tuple[str, ...]
    base_risk_score: int
    severity: str
    chokepoint_remediation: str


_CHAIN_TEMPLATES: Tuple[_ChainTemplate, ...] = (
    _ChainTemplate(
        chain_id="AP-001",
        name="Credential Exposure to Account / Infrastructure Takeover",
        kill_chain_stages=("Credential Access", "Initial Access", "Privilege Escalation"),
        stage_a_keywords=(".env", "api key", "secret", "private key", "imds", "169.254.169.254", "t1552"),
        stage_b_keywords=("auth", "jwt", "admin", "login", "ssh", "t1078", "broken authentication"),
        base_risk_score=92,
        severity="CRITICAL",
        chokepoint_remediation="Block public access to secret files/IMDS, rotate leaked credentials immediately, and enforce MFA/short-lived tokens.",
    ),
    _ChainTemplate(
        chain_id="AP-002",
        name="Client-Side Injection / Permissive CORS to Session Hijacking",
        kill_chain_stages=("Initial Access", "Credential Access"),
        stage_a_keywords=("xss", "cross-site scripting", "missing csp", "content-security-policy", "cors", "t1189"),
        stage_b_keywords=("httponly", "samesite", "session cookie", "insecure cookie", "t1539"),
        base_risk_score=84,
        severity="HIGH",
        chokepoint_remediation="Enforce HttpOnly + Secure + SameSite cookies and deploy a strict Content-Security-Policy and CORS origin allowlist.",
    ),
    _ChainTemplate(
        chain_id="AP-003",
        name="Attack Surface Discovery to Public-Facing Application Exploitation",
        kill_chain_stages=("Reconnaissance", "Initial Access", "Execution"),
        stage_a_keywords=("swagger", "openapi", "exposed endpoint", "directory listing", ".git", "metrics", "t1595"),
        stage_b_keywords=("sql injection", "sqli", "rce", "command injection", "ssrf", "path traversal", "shell=true", "t1190", "t1059"),
        base_risk_score=88,
        severity="CRITICAL",
        chokepoint_remediation="Fix the underlying injection/execution vulnerability with parameterized queries/safe APIs and restrict internal docs/metrics endpoints.",
    ),
    _ChainTemplate(
        chain_id="AP-004",
        name="Weak Transport Security to Credential Interception",
        kill_chain_stages=("Credential Access", "Collection"),
        stage_a_keywords=("weak tls", "tlsv1.0", "tlsv1.1", "sslv3", "missing hsts", "expired certificate", "t1557"),
        stage_b_keywords=("cookie", "login", "auth", "token", "password", "t1539", "t1078"),
        base_risk_score=74,
        severity="HIGH",
        chokepoint_remediation="Enforce TLS 1.2+/1.3, enable HSTS with preload, and mark all authentication cookies as Secure.",
    ),
    _ChainTemplate(
        chain_id="AP-005",
        name="Initial Foothold to Host Privilege Escalation",
        kill_chain_stages=("Execution", "Privilege Escalation"),
        stage_a_keywords=("command injection", "rce", "shell=true", "ssh password", "brute force", "t1059", "t1110"),
        stage_b_keywords=("sudoers", "nopasswd", "suid", "root login", "permitrootlogin", "privilege escalation", "t1548"),
        base_risk_score=95,
        severity="CRITICAL",
        chokepoint_remediation="Remove NOPASSWD sudoers/PermitRootLogin, apply least-privilege service accounts, and eliminate shell command execution.",
    ),
    _ChainTemplate(
        chain_id="AP-006",
        name="Indirect Prompt Injection to Autonomous Tool Abuse",
        kill_chain_stages=("Initial Access (ATLAS)", "Execution"),
        stage_a_keywords=("prompt injection", "indirect prompt injection", "jailbreak", "aml.t0051"),
        stage_b_keywords=("subprocess", "shell=true", "command injection", "tool", "action_executor", "t1059"),
        base_risk_score=90,
        severity="CRITICAL",
        chokepoint_remediation="Enforce untrusted-data isolation, strict tool-argument allowlists, and Human-in-the-Loop approval for high-risk actions.",
    ),
)


def _finding_text(finding: Dict[str, Any]) -> str:
    mitre_ids = " ".join(
        str(t.get("technique_id", "")) for t in (finding.get("mitre_attack") or [])
    )
    return " ".join(
        str(finding.get(k) or "")
        for k in ("title", "description", "summary", "category", "cwe")
    ).lower() + " " + mitre_ids.lower()


def build_attack_paths(findings: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Identify multi-step defensive attack paths and highest-leverage chokepoints."""
    indexed: List[Tuple[int, Dict[str, Any], str]] = [
        (idx, dict(f), _finding_text(f)) for idx, f in enumerate(findings)
    ]

    chains: List[Dict[str, Any]] = []
    for tpl in _CHAIN_TEMPLATES:
        stage_a_hits = [
            (idx, f)
            for idx, f, text in indexed
            if any(kw in text for kw in tpl.stage_a_keywords)
        ]
        stage_b_hits = [
            (idx, f)
            for idx, f, text in indexed
            if any(kw in text for kw in tpl.stage_b_keywords)
        ]

        # Require distinct findings across stage A and stage B to form a true chain
        distinct_pairs = [
            (fa, fb)
            for idx_a, fa in stage_a_hits
            for idx_b, fb in stage_b_hits
            if idx_a != idx_b
        ]
        if not distinct_pairs:
            continue

        # Deduplicate participating findings preserving order
        seen_titles: set[str] = set()
        steps: List[Dict[str, Any]] = []
        for stage_label, hits in (("Entry / Enabler", stage_a_hits), ("Impact / Escalation", stage_b_hits)):
            for _, f in hits:
                title = str(f.get("title") or "Untitled Finding")
                key = f"{stage_label}:{title}"
                if key in seen_titles:
                    continue
                seen_titles.add(key)
                steps.append(
                    {
                        "stage": stage_label,
                        "title": title,
                        "severity": str(f.get("severity") or "MEDIUM").upper(),
                        "confirmed": bool(f.get("confirmed", False)),
                    }
                )

        confirmed_boost = 3 if any(s["confirmed"] for s in steps) else 0
        risk_score = min(100, tpl.base_risk_score + confirmed_boost)

        chains.append(
            {
                "chain_id": tpl.chain_id,
                "name": tpl.name,
                "severity": tpl.severity,
                "combined_risk_score": risk_score,
                "kill_chain_stages": list(tpl.kill_chain_stages),
                "step_count": len(steps),
                "steps": steps,
                "chokepoint_remediation": tpl.chokepoint_remediation,
            }
        )

    chains.sort(key=lambda c: (-c["combined_risk_score"], c["chain_id"]))
    return {
        "total_findings_analyzed": len(findings),
        "attack_paths_found": len(chains),
        "highest_chain_risk": chains[0]["combined_risk_score"] if chains else 0,
        "chains": chains,
    }


class ValidationChainingAgent(BaseAgent):
    """Red Team Control Verifier & Defensive Attack Path Chaining Agent."""

    def __init__(self) -> None:
        super().__init__(
            name="ValidationChainingAgent",
            system_instruction=(
                "You are a defensive vulnerability validation and attack-path chaining agent. "
                "Verify security controls non-destructively within authorized scope and prioritize "
                "remediations that break multi-step attack chains."
            ),
            tools=[],
        )

    def run_validation(
        self,
        target: str,
        check_type: str,
        *,
        allowed_targets: Optional[Sequence[str]] = None,
        excluded_targets: Optional[Sequence[str]] = None,
        diagnostic_path: str = "/.env",
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> Dict[str, Any]:
        res = verify_finding_controls(
            target=target,
            check_type=check_type,
            allowed_targets=allowed_targets,
            excluded_targets=excluded_targets,
            diagnostic_path=diagnostic_path,
            timeout=timeout,
        )
        payload = res.to_dict()
        if res.status == "BLOCKED":
            event_bus.emit(
                event_type="validation_blocked",
                source=self.name,
                message=f"Control check '{check_type}' blocked for target '{target}': {res.summary}",
                level="warning",
                meta={"check_type": check_type, "target": target},
            )
        else:
            event_bus.emit(
                event_type="validation_complete",
                source=self.name,
                message=f"Control check '{check_type}' on {res.target}: {res.status} ({res.severity})",
                level="info",
                meta={"check_type": check_type, "status": res.status, "severity": res.severity},
            )
        return payload

    def analyze_attack_paths(self, findings: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        report = build_attack_paths(findings)
        event_bus.emit(
            event_type="attack_paths_analyzed",
            source=self.name,
            message=f"Analyzed {report['total_findings_analyzed']} finding(s); identified {report['attack_paths_found']} attack path(s).",
            level="info",
            meta={
                "attack_paths_found": report["attack_paths_found"],
                "highest_chain_risk": report["highest_chain_risk"],
            },
        )
        return report


validation_chaining_agent = ValidationChainingAgent()

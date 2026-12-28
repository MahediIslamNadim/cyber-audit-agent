"""
Recon & Attack Surface Discovery Agent (RT-2)
=============================================
Authorized, non-destructive reconnaissance and attack-surface discovery for
Red Teaming engagements. Enforces strict fail-closed scope authorization before
every network request (integrating automatically with ScopeGuard if available,
plus explicit allowlist/exclusion & SSRF metadata guards).

Capabilities:
  - HTTP surface probing (status, redirect target, banners, security headers,
    cookie flags, CORS exposure, tech-stack fingerprinting)
  - Bounded non-destructive endpoint discovery (robots.txt, security.txt,
    OpenAPI/Swagger, GraphQL, /metrics, /.env, /.git/HEAD)
  - TLS certificate & protocol inspection (expiry countdown, SANs, weak TLS)
  - Deterministic attack-surface risk scoring + BaseAgent LLM tool loop
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from agents.base import BaseAgent
from event_bus import event_bus

MAX_BODY_BYTES = 65536
DEFAULT_USER_AGENT = "CyberAuditAgent-Recon/1.0 (+authorized-redteam)"

REQUIRED_SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

DEFAULT_DISCOVERY_PATHS = [
    "robots.txt",
    "sitemap.xml",
    ".well-known/security.txt",
    "openapi.json",
    "swagger.json",
    "docs",
    "graphql",
    "health",
    "metrics",
    ".env",
    ".git/HEAD",
]

SENSITIVE_ENDPOINTS = {
    ".env": ("HIGH", "Exposed environment file (.env) may leak secrets/credentials."),
    ".git/HEAD": ("HIGH", "Exposed Git metadata (.git/HEAD) may allow source code recovery."),
    "metrics": ("MEDIUM", "Unauthenticated /metrics endpoint exposes internal telemetry."),
    "openapi.json": ("LOW", "Public OpenAPI schema reveals full API attack surface."),
    "swagger.json": ("LOW", "Public Swagger schema reveals full API attack surface."),
    "docs": ("INFO", "Interactive API documentation is publicly accessible."),
    "graphql": ("INFO", "GraphQL endpoint detected; verify introspection is disabled."),
}

TECH_SIGNATURES: List[Tuple[str, str, str]] = [
    ("nginx", "header:server", r"nginx"),
    ("Apache", "header:server", r"apache"),
    ("Cloudflare", "header:server", r"cloudflare"),
    ("Uvicorn/FastAPI", "header:server", r"uvicorn"),
    ("Gunicorn", "header:server", r"gunicorn"),
    ("Express", "header:x-powered-by", r"express"),
    ("PHP", "header:x-powered-by", r"php"),
    ("ASP.NET", "header:x-powered-by", r"asp\.net"),
    ("Next.js", "header:x-powered-by", r"next\.js"),
    ("WordPress", "body", r"wp-content|wp-includes|wordpress"),
    ("React", "body", r"__REACT_DEVTOOLS|data-reactroot|react-dom"),
    ("Django", "body", r"csrfmiddlewaretoken"),
    ("FastAPI/Swagger", "body", r"swagger-ui|openapi\.json"),
]

_CLOUD_METADATA_NETS = [
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
]

RECON_SYSTEM_PROMPT = """You are ReconAgent, an authorized Red Team Attack Surface Discovery specialist.
You perform strictly non-destructive reconnaissance on explicitly authorized targets ONLY.

Workflow:
1. Run `probe_http_surface` on the authorized target URL to inspect headers, banners, cookies, CORS, and technology stack.
2. Run `discover_common_endpoints` to identify exposed API docs, telemetry, or sensitive files (e.g., .env, .git/HEAD, openapi.json).
3. For HTTPS targets, run `inspect_tls_certificate` to check TLS protocol version and certificate expiration.
4. Synthesize a concise Red Team Attack Surface Report starting with `SEVERITY: HIGH|MEDIUM|LOW|INFO` and listing prioritized findings and defensive hardening steps.
"""


def _extract_host(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").strip().lower().rstrip(".")
    host_part = raw.split("/", 1)[0]
    if host_part.startswith("[") and "]" in host_part:
        return host_part[1 : host_part.index("]")].strip().lower()
    if host_part.count(":") == 1:
        host_part = host_part.split(":", 1)[0]
    return host_part.strip().lower().rstrip(".")


def _domain_matches(host: str, pattern: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    p = (pattern or "").strip().lower().rstrip(".")
    if not h or not p:
        return False
    if p.startswith("*."):
        suffix = p[2:]
        return h.endswith("." + suffix) and len(h) > len(suffix) + 1
    return h == p


def _ip_in_cidr(host: str, entry: str) -> bool:
    try:
        addr = ipaddress.ip_address(host)
        net = ipaddress.ip_network(entry.strip(), strict=False)
        return addr.version == net.version and addr in net
    except ValueError:
        return False


def _host_matches_entry(target: str, host: str, entry: str) -> bool:
    rule = (entry or "").strip()
    if not rule:
        return False
    if "://" in rule:
        return target.lower().startswith(rule.lower())
    if _ip_in_cidr(host, rule):
        return True
    return _domain_matches(host, rule)


def _env_allowed_targets() -> List[str]:
    raw = os.getenv("REDTEAM_ALLOWED_TARGETS", "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def authorize_recon_target(
    target: str,
    allowed_targets: Optional[List[str]] = None,
    excluded_targets: Optional[List[str]] = None,
) -> Tuple[bool, str]:
    """
    Fail-closed scope authorization check for recon targets.
    1. Enforces valid http/https scheme for URLs and blocks cloud metadata IPs.
    2. Checks optional explicit allowlist/exclusions or REDTEAM_ALLOWED_TARGETS env var.
    3. Integrates automatically with `scope_guard` when available and no explicit allowlist is passed.
    """
    clean = (target or "").strip()
    if not clean:
        return False, "empty_target"

    if "://" in clean:
        parsed = urlparse(clean)
        if parsed.scheme.lower() not in ("http", "https"):
            return False, f"unsupported_scheme:{parsed.scheme}"
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    else:
        host = _extract_host(clean)

    if not host:
        return False, "invalid_host"

    # Block cloud metadata endpoints (SSRF safety guardrail)
    try:
        ip_obj = ipaddress.ip_address(host)
        if any(ip_obj in net for net in _CLOUD_METADATA_NETS) or ip_obj.is_unspecified:
            return False, "blocked_metadata_or_unspecified_ip"
    except ValueError:
        pass

    exclusions = list(excluded_targets or [])
    if any(_host_matches_entry(clean, host, ex) for ex in exclusions):
        return False, "excluded_target"

    explicit_allow = list(allowed_targets) if allowed_targets is not None else _env_allowed_targets()
    if explicit_allow:
        if any(_host_matches_entry(clean, host, pat) for pat in explicit_allow):
            return True, "allowed"
        return False, "not_in_allowlist"

    # Fallback to ScopeGuard (RT-1) if present in the repository
    try:
        from scope_guard import scope_guard

        decision = scope_guard.check_target(
            target=clean,
            target_type="url" if "://" in clean else "domain",
            action="recon",
            destructive=False,
            actor="ReconAgent",
        )
        return decision.allowed, decision.reason
    except ImportError:
        return False, "no_authorized_scope_configured"


def _fingerprint_tech(headers: Dict[str, str], body: str) -> List[str]:
    detected: List[str] = []
    for tech, source, pattern in TECH_SIGNATURES:
        if source.startswith("header:"):
            hdr_val = headers.get(source.split(":", 1)[1], "")
            if hdr_val and re.search(pattern, hdr_val, re.IGNORECASE):
                if tech not in detected:
                    detected.append(tech)
        elif source == "body" and body:
            if re.search(pattern, body, re.IGNORECASE):
                if tech not in detected:
                    detected.append(tech)
    return detected


def _audit_cookies(set_cookie_values: List[str], is_https: bool) -> List[Dict[str, Any]]:
    issues: List[Dict[str, Any]] = []
    for raw_cookie in set_cookie_values:
        cookie_name = raw_cookie.split("=", 1)[0].strip()[:60]
        lower = raw_cookie.lower()
        missing: List[str] = []
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if is_https and "secure" not in lower:
            missing.append("Secure")
        if "samesite=" not in lower:
            missing.append("SameSite")
        if missing:
            issues.append({"cookie": cookie_name, "missing_flags": missing})
    return issues


def probe_http_surface(
    url: str,
    timeout: float = 6.0,
    allowed_targets: Optional[List[str]] = None,
    excluded_targets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Non-destructive HTTP probe of an authorized target URL.
    Inspects headers, banners, missing security headers, cookie flags, CORS, and tech stack.
    """
    ok, reason = authorize_recon_target(url, allowed_targets, excluded_targets)
    if not ok:
        return {"ok": False, "blocked": True, "url": url, "error": f"[RoE BLOCKED] {reason}", "reason": reason}

    req = Request(url, headers={"User-Agent": DEFAULT_USER_AGENT}, method="GET")
    status_code = 0
    final_url = url
    raw_headers: Dict[str, str] = {}
    set_cookies: List[str] = []
    body_text = ""

    try:
        with urlopen(req, timeout=max(1.0, min(float(timeout), 15.0))) as resp:  # nosec B310
            status_code = int(getattr(resp, "status", 200))
            final_url = resp.geturl() or url
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            if hasattr(resp.headers, "get_all"):
                set_cookies = resp.headers.get_all("Set-Cookie") or []
            body_text = resp.read(MAX_BODY_BYTES).decode("utf-8", errors="ignore")
    except HTTPError as exc:
        status_code = int(exc.code)
        final_url = exc.geturl() or url
        raw_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        if exc.headers and hasattr(exc.headers, "get_all"):
            set_cookies = exc.headers.get_all("Set-Cookie") or []
        try:
            body_text = exc.read(MAX_BODY_BYTES).decode("utf-8", errors="ignore")
        except Exception:
            body_text = ""
    except (URLError, TimeoutError, OSError) as exc:
        return {"ok": False, "blocked": False, "url": url, "error": f"HTTP probe failed: {exc}"}

    is_https = urlparse(final_url).scheme.lower() == "https"
    missing_headers = [
        h for h in REQUIRED_SECURITY_HEADERS
        if h not in raw_headers and (h != "strict-transport-security" or is_https)
    ]

    banners = {
        k: raw_headers[k]
        for k in ("server", "x-powered-by", "via", "x-aspnet-version")
        if k in raw_headers
    }
    version_leaks = [
        f"{k}: {v}"
        for k, v in banners.items()
        if re.search(r"\d+\.\d+", v)
    ]

    cors_origin = raw_headers.get("access-control-allow-origin", "")
    cors_creds = raw_headers.get("access-control-allow-credentials", "").lower() == "true"
    cors_risk = "none"
    if cors_origin == "*" and cors_creds:
        cors_risk = "HIGH"
    elif cors_origin == "*":
        cors_risk = "LOW"

    cookie_issues = _audit_cookies(set_cookies, is_https=is_https)
    tech_stack = _fingerprint_tech(raw_headers, body_text)
    directory_listing = bool(re.search(r"<title>\s*Index of /", body_text, re.IGNORECASE))

    return {
        "ok": True,
        "blocked": False,
        "url": url,
        "final_url": final_url,
        "status_code": status_code,
        "banners": banners,
        "version_leaks": version_leaks,
        "missing_security_headers": missing_headers,
        "cookie_issues": cookie_issues,
        "cors": {"allow_origin": cors_origin, "allow_credentials": cors_creds, "risk": cors_risk},
        "tech_stack": tech_stack,
        "directory_listing": directory_listing,
    }


def discover_common_endpoints(
    base_url: str,
    paths: Optional[List[str]] = None,
    timeout: float = 4.0,
    allowed_targets: Optional[List[str]] = None,
    excluded_targets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Bounded, non-destructive endpoint discovery on an authorized base URL (max 12 paths).
    """
    ok, reason = authorize_recon_target(base_url, allowed_targets, excluded_targets)
    if not ok:
        return {"ok": False, "blocked": True, "base_url": base_url, "error": f"[RoE BLOCKED] {reason}", "reason": reason}

    candidate_paths = [p.lstrip("/") for p in (paths or DEFAULT_DISCOVERY_PATHS)][:12]
    normalized_base = base_url.rstrip("/") + "/"
    discovered: List[Dict[str, Any]] = []

    for rel in candidate_paths:
        full_url = urljoin(normalized_base, rel)
        p_ok, _ = authorize_recon_target(full_url, allowed_targets, excluded_targets)
        if not p_ok:
            continue

        req = Request(full_url, headers={"User-Agent": DEFAULT_USER_AGENT}, method="GET")
        status_code = 0
        content_len = 0
        try:
            with urlopen(req, timeout=max(1.0, min(float(timeout), 10.0))) as resp:  # nosec B310
                status_code = int(getattr(resp, "status", 200))
                content_len = len(resp.read(4096))
        except HTTPError as exc:
            status_code = int(exc.code)
        except (URLError, TimeoutError, OSError):
            continue

        if status_code in (200, 401, 403):
            sev, note = SENSITIVE_ENDPOINTS.get(rel, ("INFO", "Accessible endpoint discovered."))
            if status_code in (401, 403) and sev in ("HIGH", "MEDIUM"):
                sev = "INFO"
                note = f"Endpoint exists but returned HTTP {status_code} (access restricted)."
            discovered.append(
                {
                    "path": "/" + rel,
                    "url": full_url,
                    "status_code": status_code,
                    "bytes_sampled": content_len,
                    "severity": sev,
                    "note": note,
                }
            )

    return {
        "ok": True,
        "blocked": False,
        "base_url": base_url,
        "checked_count": len(candidate_paths),
        "discovered": discovered,
    }


def inspect_tls_certificate(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    allowed_targets: Optional[List[str]] = None,
    excluded_targets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Inspect TLS protocol version, cipher suite, SANs, and certificate expiry."""
    clean_host = _extract_host(host)
    ok, reason = authorize_recon_target(clean_host, allowed_targets, excluded_targets)
    if not ok:
        return {"ok": False, "blocked": True, "host": clean_host, "error": f"[RoE BLOCKED] {reason}", "reason": reason}

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean_host, int(port)), timeout=max(1.0, min(float(timeout), 10.0))) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert() or {}
                protocol = ssock.version() or "unknown"
                cipher = ssock.cipher()
    except Exception as exc:
        return {"ok": False, "blocked": False, "host": clean_host, "port": int(port), "error": f"TLS inspection failed: {exc}"}

    not_after_raw = cert.get("notAfter", "")
    days_remaining: Optional[int] = None
    if not_after_raw:
        try:
            expiry = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_remaining = (expiry - datetime.now(timezone.utc)).days
        except ValueError:
            days_remaining = None

    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"][:20]
    weak_protocol = protocol in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
    expired = days_remaining is not None and days_remaining < 0
    expiring_soon = days_remaining is not None and 0 <= days_remaining <= 14

    severity = "INFO"
    if weak_protocol or expired:
        severity = "HIGH"
    elif expiring_soon:
        severity = "MEDIUM"

    return {
        "ok": True,
        "blocked": False,
        "host": clean_host,
        "port": int(port),
        "protocol": protocol,
        "cipher": cipher[0] if cipher else "",
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "sans": sans,
        "weak_protocol": weak_protocol,
        "expired": expired,
        "expiring_soon": expiring_soon,
        "severity": severity,
    }


RECON_TOOLS = [
    probe_http_surface,
    discover_common_endpoints,
    inspect_tls_certificate,
]


class ReconAgent(BaseAgent):
    """Authorized Red Team Recon & Attack Surface Discovery Agent."""

    def __init__(self) -> None:
        super().__init__(
            name="ReconAgent",
            system_instruction=RECON_SYSTEM_PROMPT,
            tools=RECON_TOOLS,
            max_tool_steps=6,
            temperature=0.1,
        )

    def run_surface_scan(
        self,
        target_url: str,
        allowed_targets: Optional[List[str]] = None,
        excluded_targets: Optional[List[str]] = None,
        check_endpoints: bool = True,
        check_tls: bool = True,
    ) -> Dict[str, Any]:
        """
        Deterministic, non-destructive attack-surface scan that works standalone or
        as structured input for LLM-driven Red Team chaining.
        """
        ok, reason = authorize_recon_target(target_url, allowed_targets, excluded_targets)
        if not ok:
            event_bus.emit(
                event_type="recon_blocked",
                source=self.name,
                message=f"Recon blocked for '{target_url}' ({reason}).",
                level="warn",
            )
            return {
                "ok": False,
                "blocked": True,
                "target_url": target_url,
                "reason": reason,
                "error": f"[RoE BLOCKED] {reason}",
            }

        http_res = probe_http_surface(
            target_url,
            allowed_targets=allowed_targets,
            excluded_targets=excluded_targets,
        )
        endpoints_res: Dict[str, Any] = {}
        if check_endpoints and http_res.get("ok"):
            endpoints_res = discover_common_endpoints(
                target_url,
                allowed_targets=allowed_targets,
                excluded_targets=excluded_targets,
            )

        parsed = urlparse(target_url)
        tls_res: Dict[str, Any] = {}
        if check_tls and parsed.scheme.lower() == "https" and parsed.hostname:
            tls_res = inspect_tls_certificate(
                parsed.hostname,
                port=parsed.port or 443,
                allowed_targets=allowed_targets,
                excluded_targets=excluded_targets,
            )

        findings: List[Dict[str, str]] = []
        if http_res.get("ok"):
            if http_res.get("directory_listing"):
                findings.append({"severity": "HIGH", "title": "Directory listing enabled", "detail": target_url})
            if http_res.get("cors", {}).get("risk") == "HIGH":
                findings.append({"severity": "HIGH", "title": "Wildcard CORS with credentials", "detail": "Access-Control-Allow-Origin: * with credentials"})
            if http_res.get("missing_security_headers"):
                findings.append(
                    {
                        "severity": "MEDIUM" if len(http_res["missing_security_headers"]) >= 3 else "LOW",
                        "title": "Missing HTTP security headers",
                        "detail": ", ".join(http_res["missing_security_headers"]),
                    }
                )
            if http_res.get("cookie_issues"):
                findings.append(
                    {
                        "severity": "MEDIUM",
                        "title": "Cookies missing security flags",
                        "detail": ", ".join(f"{c['cookie']} ({'/'.join(c['missing_flags'])})" for c in http_res["cookie_issues"]),
                    }
                )
            if http_res.get("version_leaks"):
                findings.append(
                    {
                        "severity": "LOW",
                        "title": "Server/runtime version disclosure",
                        "detail": "; ".join(http_res["version_leaks"]),
                    }
                )

        for ep in endpoints_res.get("discovered", []):
            if ep["severity"] in ("HIGH", "MEDIUM", "LOW"):
                findings.append(
                    {
                        "severity": ep["severity"],
                        "title": f"Exposed endpoint {ep['path']} (HTTP {ep['status_code']})",
                        "detail": ep["note"],
                    }
                )

        if tls_res.get("ok") and tls_res.get("severity") in ("HIGH", "MEDIUM"):
            findings.append(
                {
                    "severity": tls_res["severity"],
                    "title": f"TLS posture issue ({tls_res.get('protocol')})",
                    "detail": f"days_remaining={tls_res.get('days_remaining')}, weak={tls_res.get('weak_protocol')}",
                }
            )

        sev_rank = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
        overall_severity = "INFO"
        score = 0
        weights = {"HIGH": 35, "MEDIUM": 15, "LOW": 5, "INFO": 0}
        for f in findings:
            if sev_rank[f["severity"]] > sev_rank[overall_severity]:
                overall_severity = f["severity"]
            score += weights[f["severity"]]
        score = min(100, score)

        event_bus.emit(
            event_type="recon_complete",
            source=self.name,
            message=(
                f"Attack surface scan finished for '{target_url}': "
                f"severity={overall_severity}, score={score}/100, findings={len(findings)}."
            ),
            level="warn" if overall_severity in ("HIGH", "MEDIUM") else "success",
        )

        return {
            "ok": True,
            "blocked": False,
            "target_url": target_url,
            "severity": overall_severity,
            "attack_surface_score": score,
            "tech_stack": http_res.get("tech_stack", []),
            "findings": findings,
            "http": http_res,
            "endpoints": endpoints_res,
            "tls": tls_res,
        }


recon_agent = ReconAgent()

"""RT-20: Network Exposure, TLS/SSL & HTTP Security Header Auditor.

Offline, Docker-free, zero-dependency evaluator for:
- TLS/SSL posture snapshots (protocol versions, weak ciphers, certificate expiry,
  self-signed certificates, hostname mismatches, and weak key sizes)
- HTTP response security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, CORS misconfigurations, Set-Cookie flags,
  and leaky server fingerprinting headers)

Produces CWE + MITRE ATT&CK tags, a 0-100 hardening score, risk grade (A-F),
and actionable Nginx/FastAPI remediation snippets.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

DEPRECATED_TLS_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tls1.0", "tls1.1"}
WEAK_CIPHER_TOKENS = ("rc4", "des", "3des", "md5", "export", "null", "anon", "adh", "aecdh", "idea")
LEAKY_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-runtime")
MIN_HSTS_MAX_AGE = 15552000  # 180 days


@dataclass
class ExposureFinding:
    rule_id: str
    title: str
    severity: str
    category: str  # tls | headers | cors | cookie | fingerprint
    target: str
    description: str
    evidence: str
    remediation: str
    cwe: str
    mitre_attack: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ExposureAuditReport:
    target: str
    hardening_score: int = 100
    risk_grade: str = "A"
    findings: List[ExposureFinding] = field(default_factory=list)

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "hardening_score": self.hardening_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _compute_score_and_grade(findings: Sequence[ExposureFinding]) -> Tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _lower_headers(headers: Mapping[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in headers.items():
        if isinstance(v, list):
            out[str(k).strip().lower()] = "; ".join(str(x) for x in v)
        else:
            out[str(k).strip().lower()] = str(v)
    return out


def audit_tls_snapshot(
    snapshot: Dict[str, Any],
    target: str = "<endpoint>",
    now: Optional[datetime] = None,
) -> List[ExposureFinding]:
    """Evaluate a TLS/SSL configuration & certificate metadata snapshot."""
    findings: List[ExposureFinding] = []
    ref_now = now or datetime.now(timezone.utc)

    # 1. Deprecated protocols
    protocols = [str(p).strip() for p in (snapshot.get("protocols") or [])]
    if snapshot.get("protocol"):
        protocols.append(str(snapshot["protocol"]).strip())

    bad_protos = sorted({p for p in protocols if p.lower().replace(" ", "") in DEPRECATED_TLS_PROTOCOLS})
    if bad_protos:
        is_ssl = any(p.lower().startswith("ssl") for p in bad_protos)
        findings.append(
            ExposureFinding(
                rule_id="TLS-001",
                title=f"Deprecated TLS/SSL Protocol Enabled: {', '.join(bad_protos)}",
                severity="CRITICAL" if is_ssl else "HIGH",
                category="tls",
                target=target,
                description="Legacy SSL/TLS protocol versions are vulnerable to downgrade and cryptanalytic attacks.",
                evidence=f"enabled_protocols={bad_protos}",
                remediation="Set `ssl_protocols TLSv1.2 TLSv1.3;` in Nginx and restart the service.",
                cwe="CWE-327",
                mitre_attack="T1557",
            )
        )

    # 2. Weak cipher suites
    ciphers = [str(c).strip() for c in (snapshot.get("ciphers") or [])]
    if snapshot.get("cipher"):
        ciphers.append(str(snapshot["cipher"]).strip())

    weak_ciphers = []
    for c in ciphers:
        low = c.lower()
        if any(tok in low for tok in WEAK_CIPHER_TOKENS):
            weak_ciphers.append(c)
    if weak_ciphers:
        findings.append(
            ExposureFinding(
                rule_id="TLS-002",
                title="Weak Cipher Suite(s) Enabled",
                severity="HIGH",
                category="tls",
                target=target,
                description="Configured cipher suite(s) include broken or export-grade algorithms (RC4/DES/3DES/MD5/NULL/ANON).",
                evidence=f"weak_ciphers={sorted(set(weak_ciphers))}",
                remediation="Restrict ciphers to modern AEAD suites (ECDHE + AES-GCM / CHACHA20-POLY1305).",
                cwe="CWE-326",
                mitre_attack="T1557",
            )
        )

    # 3. Certificate expiration
    not_after = _parse_iso_dt(snapshot.get("cert_not_after"))
    if not_after is not None:
        days_left = (not_after - ref_now).days
        if days_left < 0:
            findings.append(
                ExposureFinding(
                    rule_id="TLS-003",
                    title="TLS Certificate Expired",
                    severity="CRITICAL",
                    category="tls",
                    target=target,
                    description=f"Certificate expired {abs(days_left)} day(s) ago.",
                    evidence=f"cert_not_after={not_after.isoformat()}",
                    remediation="Renew certificate immediately via Certbot (`sudo certbot renew --force-renewal`).",
                    cwe="CWE-298",
                    mitre_attack="T1557",
                )
            )
        elif days_left <= 30:
            findings.append(
                ExposureFinding(
                    rule_id="TLS-004",
                    title=f"TLS Certificate Expiring Soon ({days_left} days left)",
                    severity="MEDIUM",
                    category="tls",
                    target=target,
                    description="Certificate will expire within 30 days, risking outage or browser warnings.",
                    evidence=f"cert_not_after={not_after.isoformat()}, days_left={days_left}",
                    remediation="Verify automated Certbot systemd timer and run `sudo certbot renew --dry-run`.",
                    cwe="CWE-298",
                    mitre_attack="T1557",
                )
            )

    # 4. Self-signed / untrusted certificate
    if snapshot.get("self_signed") is True:
        findings.append(
            ExposureFinding(
                rule_id="TLS-005",
                title="Self-Signed TLS Certificate",
                severity="HIGH",
                category="tls",
                target=target,
                description="Endpoint uses a self-signed certificate that is vulnerable to active MITM interception.",
                evidence="self_signed=True",
                remediation="Replace with a CA-issued certificate (e.g. Let's Encrypt via Certbot).",
                cwe="CWE-295",
                mitre_attack="T1557",
            )
        )

    # 5. Hostname mismatch
    if snapshot.get("hostname_match") is False:
        findings.append(
            ExposureFinding(
                rule_id="TLS-006",
                title="TLS Certificate Hostname Mismatch",
                severity="HIGH",
                category="tls",
                target=target,
                description="Certificate SAN/CN does not match the target hostname.",
                evidence="hostname_match=False",
                remediation="Re-issue the certificate including the exact target hostname in SANs.",
                cwe="CWE-297",
                mitre_attack="T1557",
            )
        )

    # 6. Weak RSA/DSA key size
    key_bits = snapshot.get("key_bits")
    if isinstance(key_bits, int) and key_bits < 2048:
        findings.append(
            ExposureFinding(
                rule_id="TLS-007",
                title=f"Weak Certificate Key Size ({key_bits} bits)",
                severity="HIGH",
                category="tls",
                target=target,
                description="Certificate public key is smaller than 2048 bits.",
                evidence=f"key_bits={key_bits}",
                remediation="Generate at least a 2048-bit RSA key or P-256 ECDSA key.",
                cwe="CWE-326",
                mitre_attack="T1557",
            )
        )

    return findings


def audit_http_headers(
    headers: Mapping[str, Any],
    target: str = "<endpoint>",
    set_cookies: Optional[Sequence[str]] = None,
) -> List[ExposureFinding]:
    """Evaluate HTTP response headers for defensive hardening gaps."""
    findings: List[ExposureFinding] = []
    h = _lower_headers(headers)

    # 1. HSTS
    hsts = h.get("strict-transport-security", "")
    if not hsts:
        findings.append(
            ExposureFinding(
                rule_id="HDR-001",
                title="Missing Strict-Transport-Security (HSTS)",
                severity="MEDIUM",
                category="headers",
                target=target,
                description="Browsers are not instructed to enforce HTTPS-only connections.",
                evidence="Strict-Transport-Security header absent",
                remediation='Add header: Strict-Transport-Security: "max-age=31536000; includeSubDomains".',
                cwe="CWE-319",
                mitre_attack="T1557",
            )
        )
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, flags=re.IGNORECASE)
        if not m or int(m.group(1)) < MIN_HSTS_MAX_AGE:
            findings.append(
                ExposureFinding(
                    rule_id="HDR-002",
                    title="Weak HSTS max-age Value",
                    severity="LOW",
                    category="headers",
                    target=target,
                    description=f"HSTS max-age should be at least {MIN_HSTS_MAX_AGE} seconds (180 days).",
                    evidence=f"Strict-Transport-Security: {hsts}",
                    remediation='Increase max-age to 31536000 (1 year) and add includeSubDomains.',
                    cwe="CWE-319",
                    mitre_attack="T1557",
                )
            )

    # 2. Content-Security-Policy
    csp = h.get("content-security-policy", "")
    if not csp:
        findings.append(
            ExposureFinding(
                rule_id="HDR-003",
                title="Missing Content-Security-Policy (CSP)",
                severity="MEDIUM",
                category="headers",
                target=target,
                description="Absence of CSP weakens defense-in-depth against XSS and data injection.",
                evidence="Content-Security-Policy header absent",
                remediation="Define a restrictive CSP (e.g. default-src 'self'; object-src 'none'; frame-ancestors 'none').",
                cwe="CWE-693",
                mitre_attack="T1190",
            )
        )
    else:
        csp_low = csp.lower()
        if "'unsafe-eval'" in csp_low or "default-src *" in csp_low:
            findings.append(
                ExposureFinding(
                    rule_id="HDR-004",
                    title="Overly Permissive Content-Security-Policy",
                    severity="MEDIUM",
                    category="headers",
                    target=target,
                    description="CSP permits 'unsafe-eval' or wildcard default-src *, reducing XSS protection.",
                    evidence=f"Content-Security-Policy: {csp[:160]}",
                    remediation="Remove 'unsafe-eval' and replace wildcard '*' with explicit trusted origins.",
                    cwe="CWE-693",
                    mitre_attack="T1190",
                )
            )

    # 3. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
    xfo = h.get("x-frame-options", "")
    if not xfo and "frame-ancestors" not in csp.lower():
        findings.append(
            ExposureFinding(
                rule_id="HDR-005",
                title="Missing Clickjacking Protection (X-Frame-Options)",
                severity="LOW",
                category="headers",
                target=target,
                description="Neither X-Frame-Options nor CSP frame-ancestors is configured.",
                evidence="X-Frame-Options absent and no frame-ancestors directive",
                remediation="Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.",
                cwe="CWE-1021",
                mitre_attack="T1185",
            )
        )

    # 4. MIME sniffing
    if h.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(
            ExposureFinding(
                rule_id="HDR-006",
                title="Missing X-Content-Type-Options: nosniff",
                severity="LOW",
                category="headers",
                target=target,
                description="Browsers may MIME-sniff responses into executable content types.",
                evidence=f"X-Content-Type-Options={h.get('x-content-type-options', '<missing>')}",
                remediation="Add header: X-Content-Type-Options: nosniff.",
                cwe="CWE-16",
                mitre_attack="T1190",
            )
        )

    # 5. Referrer-Policy
    if not h.get("referrer-policy"):
        findings.append(
            ExposureFinding(
                rule_id="HDR-007",
                title="Missing Referrer-Policy Header",
                severity="INFO",
                category="headers",
                target=target,
                description="URL paths/query tokens could leak via the Referer header on cross-origin navigation.",
                evidence="Referrer-Policy header absent",
                remediation="Add header: Referrer-Policy: strict-origin-when-cross-origin.",
                cwe="CWE-200",
                mitre_attack="T1592",
            )
        )

    # 6. Permissions-Policy
    if not h.get("permissions-policy"):
        findings.append(
            ExposureFinding(
                rule_id="HDR-008",
                title="Missing Permissions-Policy Header",
                severity="INFO",
                category="headers",
                target=target,
                description="Browser features (camera, microphone, geolocation) are not explicitly restricted.",
                evidence="Permissions-Policy header absent",
                remediation="Add header: Permissions-Policy: geolocation=(), microphone=(), camera=().",
                cwe="CWE-16",
                mitre_attack="T1592",
            )
        )

    # 7. CORS misconfiguration
    acao = h.get("access-control-allow-origin", "").strip()
    acac = h.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            ExposureFinding(
                rule_id="CORS-001",
                title="Wildcard CORS With Credentials Enabled",
                severity="CRITICAL",
                category="cors",
                target=target,
                description="Combining Access-Control-Allow-Origin: * with Allow-Credentials: true allows cross-origin credentialed reads.",
                evidence=f"ACAO={acao}, ACAC={acac}",
                remediation="Return an explicit allowlisted origin instead of '*' when credentials are enabled.",
                cwe="CWE-942",
                mitre_attack="T1190",
            )
        )

    # 8. Leaky server fingerprinting headers
    for hdr in LEAKY_HEADERS:
        val = h.get(hdr, "").strip()
        if val and re.search(r"\d+\.\d+", val):
            findings.append(
                ExposureFinding(
                    rule_id="FP-001",
                    title=f"Version Leak in Response Header: {hdr}",
                    severity="LOW",
                    category="fingerprint",
                    target=target,
                    description="Response header exposes exact software version, aiding targeted exploit selection.",
                    evidence=f"{hdr}: {val}",
                    remediation=f"Disable version disclosure (`server_tokens off;` in Nginx and strip `{hdr}`).",
                    cwe="CWE-200",
                    mitre_attack="T1592",
                )
            )

    # 9. Cookie security attributes
    cookie_list: List[str] = list(set_cookies) if set_cookies else []
    if not cookie_list and h.get("set-cookie"):
        cookie_list = [h["set-cookie"]]

    for raw_cookie in cookie_list:
        c_low = raw_cookie.lower()
        cookie_name = raw_cookie.split("=", 1)[0].strip() or "cookie"
        missing: List[str] = []
        if "secure" not in c_low:
            missing.append("Secure")
        if "httponly" not in c_low:
            missing.append("HttpOnly")
        if "samesite" not in c_low:
            missing.append("SameSite")
        if missing:
            sev = "HIGH" if ("HttpOnly" in missing or "Secure" in missing) else "MEDIUM"
            findings.append(
                ExposureFinding(
                    rule_id="CK-001",
                    title=f"Insecure Cookie Flags on '{cookie_name}'",
                    severity=sev,
                    category="cookie",
                    target=target,
                    description=f"Set-Cookie is missing defensive attribute(s): {', '.join(missing)}.",
                    evidence=f"cookie={cookie_name}, missing={missing}",
                    remediation="Always set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
                    cwe="CWE-614",
                    mitre_attack="T1539",
                )
            )

    return findings


def audit_endpoint_posture(
    target: str,
    headers: Mapping[str, Any],
    tls_snapshot: Optional[Dict[str, Any]] = None,
    set_cookies: Optional[Sequence[str]] = None,
    now: Optional[datetime] = None,
) -> ExposureAuditReport:
    """Run a combined TLS/SSL + HTTP Security Header + Cookie audit on an endpoint snapshot."""
    findings: List[ExposureFinding] = []
    if tls_snapshot:
        findings.extend(audit_tls_snapshot(tls_snapshot, target=target, now=now))
    findings.extend(audit_http_headers(headers, target=target, set_cookies=set_cookies))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    score, grade = _compute_score_and_grade(findings)
    return ExposureAuditReport(
        target=target,
        hardening_score=score,
        risk_grade=grade,
        findings=findings,
    )

from datetime import datetime, timedelta, timezone

from redteam_tls_headers import (
    audit_endpoint_posture,
    audit_http_headers,
    audit_tls_snapshot,
)


def test_tls_deprecated_protocol_and_weak_cipher():
    now = datetime(2026, 12, 30, tzinfo=timezone.utc)
    findings = audit_tls_snapshot(
        {
            "protocols": ["TLSv1.0", "TLSv1.1", "TLSv1.2"],
            "ciphers": ["ECDHE-RSA-RC4-SHA", "AES256-GCM-SHA384"],
            "cert_not_after": (now - timedelta(days=5)).isoformat(),
            "self_signed": True,
            "hostname_match": False,
            "key_bits": 1024,
        },
        target="https://example.internal",
        now=now,
    )
    ids = {f.rule_id for f in findings}
    assert {"TLS-001", "TLS-002", "TLS-003", "TLS-005", "TLS-006", "TLS-007"}.issubset(ids)
    assert any(f.severity == "CRITICAL" for f in findings)


def test_tls_expiring_soon_warning():
    now = datetime(2026, 12, 30, tzinfo=timezone.utc)
    findings = audit_tls_snapshot(
        {
            "protocols": ["TLSv1.3"],
            "ciphers": ["TLS_AES_256_GCM_SHA384"],
            "cert_not_after": (now + timedelta(days=12)).isoformat(),
            "self_signed": False,
            "hostname_match": True,
            "key_bits": 2048,
        },
        now=now,
    )
    assert [f.rule_id for f in findings] == ["TLS-004"]


def test_http_headers_missing_and_cors_wildcard():
    findings = audit_http_headers(
        {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
            "Server": "nginx/1.24.0",
        },
        set_cookies=["session=abc123; Path=/"],
    )
    ids = {f.rule_id for f in findings}
    assert {"HDR-001", "HDR-003", "HDR-005", "HDR-006", "CORS-001", "FP-001", "CK-001"}.issubset(ids)


def test_hardened_endpoint_scores_a():
    now = datetime(2026, 12, 30, tzinfo=timezone.utc)
    report = audit_endpoint_posture(
        target="https://soc.example.org",
        headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
            "Server": "nginx",
        },
        tls_snapshot={
            "protocols": ["TLSv1.3"],
            "ciphers": ["TLS_AES_256_GCM_SHA384"],
            "cert_not_after": (now + timedelta(days=80)).isoformat(),
            "self_signed": False,
            "hostname_match": True,
            "key_bits": 2048,
        },
        set_cookies=["access_token=xyz; Path=/; Secure; HttpOnly; SameSite=Lax"],
        now=now,
    )
    assert report.findings == []
    assert report.hardening_score == 100
    assert report.risk_grade == "A"
    assert report.to_dict()["severity_counts"]["CRITICAL"] == 0

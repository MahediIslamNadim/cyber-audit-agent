import base64
import json
from pathlib import Path

from redteam_crypto_jwt_auditor import (
    audit_crypto_path,
    audit_jwt_token,
    audit_python_crypto_source,
)


def _make_jwt(header: dict, payload: dict) -> str:
    def enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{enc(header)}.{enc(payload)}.sig"


def test_python_crypto_detects_jwt_hash_prng_cipher_and_timing():
    vuln_code = '''
import hashlib
import random
import jwt
from Crypto.Cipher import AES

def insecure(token, provided_signature, expected_signature):
    data = jwt.decode(token, "short-secret", options={"verify_signature": False})
    session_token = str(random.randint(1000, 9999))
    h = hashlib.md5(session_token.encode()).hexdigest()
    mode = AES.MODE_ECB
    if provided_signature == expected_signature:
        return data, h, mode
'''
    findings = audit_python_crypto_source(vuln_code, source="auth_bad.py")
    ids = {f.rule_id for f in findings}
    assert {"CRYPTO-001", "CRYPTO-002", "CRYPTO-003", "CRYPTO-004", "CRYPTO-005"}.issubset(ids)
    assert any(f.severity == "CRITICAL" for f in findings)


def test_python_crypto_clean_implementation():
    safe_code = '''
import hashlib
import hmac
import os
import secrets
import jwt

def secure(token, sig_a, sig_b):
    key = os.environ["JWT_SECRET"]
    data = jwt.decode(token, key, algorithms=["HS256"])
    csrf_token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(csrf_token.encode()).hexdigest()
    ok = hmac.compare_digest(sig_a, sig_b)
    return data, digest, ok
'''
    assert audit_python_crypto_source(safe_code, source="auth_good.py") == []


def test_jwt_structural_inspection_flags_none_kid_exp_and_pii():
    bad_jwt = _make_jwt(
        {"alg": "none", "kid": "../../etc/passwd"},
        {"sub": "admin", "password": "leaked-value"},
    )
    findings = audit_jwt_token(bad_jwt, source="captured.jwt")
    assert len(findings) == 4
    assert all(f.rule_id == "CRYPTO-006" for f in findings)
    assert any("none" in f.title.lower() for f in findings)
    assert any("kid" in f.title.lower() for f in findings)


def test_jwt_structural_inspection_clean_token():
    good_jwt = _make_jwt(
        {"alg": "HS256", "typ": "JWT", "kid": "key-2026-01"},
        {"sub": "user-42", "iat": 1700000000, "exp": 1700003600},
    )
    assert audit_jwt_token(good_jwt) == []


def test_audit_crypto_path_directory_and_missing(tmp_path: Path):
    (tmp_path / "weak.py").write_text(
        'import hashlib\ndef f(x): return hashlib.sha1(x).hexdigest()\n',
        encoding="utf-8",
    )
    report = audit_crypto_path(tmp_path)
    assert report.files_scanned == 1
    assert report.crypto_score == 85
    assert report.risk_grade == "B"
    assert report.to_dict()["severity_counts"]["HIGH"] == 1

    missing = audit_crypto_path("/nonexistent/crypto/audit/dir")
    assert missing.files_scanned == 0
    assert len(missing.errors) == 1

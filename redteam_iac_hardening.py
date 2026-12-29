"""RT-18: Infrastructure-as-Code (IaC), Container & Linux Service Hardening Auditor.

Zero-external-binary, Docker-free Ubuntu VPS-compatible defensive auditor for:
- systemd service units (`*.service`)
- Nginx reverse-proxy configs (`nginx.conf`, `*.conf`)
- OpenSSH daemon configs (`sshd_config`)
- Containerfiles / Dockerfiles (`Dockerfile*`)
- Docker Compose & Kubernetes manifests (`docker-compose*.yml`, `*.yaml`)

Maps findings to CIS Benchmark / CWE controls, computes a weighted 0-100
hardening score (A-F grade), and persists SHA-256 deduplicated findings with
triage lifecycle in SQLite WAL mode using static parameterized queries.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DB_NAME = os.getenv("AUDIT_DB_PATH", "audit_reports.db")

VALID_TRIAGE_STATUSES = frozenset({"open", "mitigated", "false_positive", "accepted_risk"})
VALID_CONFIG_TYPES = frozenset({"systemd", "nginx", "sshd", "dockerfile", "compose_k8s"})
SKIP_DIRS = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
})
MAX_CONFIG_BYTES = 1024 * 1024  # 1 MiB
MAX_SCAN_FILES = 200

SEVERITY_PENALTY: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

_SECRET_ENV_RE = re.compile(
    r"(?:PASSWORD|SECRET|API_KEY|PRIVATE_KEY|ACCESS_KEY|TOKEN)\s*=\s*['\"]?[A-Za-z0-9/+_.-]{8,}",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _make_fingerprint(rule_id: str, config_type: str, source_file: str, line_hint: str) -> str:
    payload = f"{rule_id}|{config_type}|{source_file}|{line_hint}".encode()
    return hashlib.sha256(payload).hexdigest()


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def _compute_hardening_score(findings: Sequence[dict[str, Any]]) -> dict[str, Any]:
    penalty = sum(SEVERITY_PENALTY.get(str(f.get("severity", "MEDIUM")).upper(), 5) for f in findings)
    score = max(0, 100 - penalty)
    return {"score": score, "grade": _score_to_grade(score)}


@contextmanager
def _db_conn(db_path: str | None = None, row_factory: bool = False) -> Iterator[sqlite3.Connection]:
    path = db_path or DB_NAME
    conn = sqlite3.connect(path, timeout=30.0)
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    if row_factory:
        conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_iac_db(db_path: str | None = None) -> None:
    """Initialize SQLite tables for RT-18 IaC & Linux hardening audits."""
    with _db_conn(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS iac_audit_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                config_types TEXT NOT NULL,
                files_scanned INTEGER NOT NULL DEFAULT 0,
                findings_count INTEGER NOT NULL DEFAULT 0,
                hardening_score INTEGER NOT NULL DEFAULT 100,
                hardening_grade TEXT NOT NULL DEFAULT 'A',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS iac_audit_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                rule_id TEXT NOT NULL,
                control_ref TEXT NOT NULL,
                config_type TEXT NOT NULL,
                source_file TEXT NOT NULL,
                line_number INTEGER NOT NULL DEFAULT 0,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                evidence TEXT NOT NULL,
                remediation TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                triage_note TEXT NOT NULL DEFAULT '',
                occurrences INTEGER NOT NULL DEFAULT 1,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
            """
        )


def detect_config_type(filename: str, content: str = "") -> str:
    """Infer configuration type from filename or content heuristics."""
    name = Path(filename).name.lower()
    if name.endswith(".service"):
        return "systemd"
    if "sshd_config" in name:
        return "sshd"
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    if "nginx" in name or name.endswith(".conf"):
        if "PermitRootLogin" in content or "PasswordAuthentication" in content:
            return "sshd"
        return "nginx"
    if name.endswith((".yml", ".yaml")) and any(
        k in content for k in ("services:", "apiVersion:", "containers:", "securityContext:")
    ):
        return "compose_k8s"
    # Content fallback
    if "[Service]" in content and "[Unit]" in content:
        return "systemd"
    if re.search(r"^\s*FROM\s+\S+", content, re.MULTILINE):
        return "dockerfile"
    if "server_name" in content or "proxy_pass" in content:
        return "nginx"
    if "PermitRootLogin" in content or "PasswordAuthentication" in content:
        return "sshd"
    raise ValueError(
        f"Could not detect supported config type for '{filename}'. "
        f"Supported: {', '.join(sorted(VALID_CONFIG_TYPES))}"
    )


def _strip_comments(lines: Sequence[str]) -> list[tuple[int, str]]:
    result: list[tuple[int, str]] = []
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        result.append((idx, stripped))
    return result


def _audit_systemd(content: str, source_file: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = _strip_comments(content.splitlines())
    kv = {line.split("=", 1)[0].strip(): (ln, line.split("=", 1)[1].strip()) for ln, line in lines if "=" in line}

    user_entry = kv.get("User")
    if not user_entry or user_entry[1] in {"root", "0"}:
        findings.append(
            {
                "rule_id": "IAC-SYS-01",
                "control_ref": "CIS-Linux-5.x / CWE-250",
                "config_type": "systemd",
                "source_file": source_file,
                "line_number": user_entry[0] if user_entry else 1,
                "severity": "HIGH",
                "title": "systemd service runs as root or omits dedicated non-root User=",
                "evidence": f"{source_file}: User={user_entry[1] if user_entry else '<unset>'}",
                "remediation": "Set `User=appuser` (dedicated unprivileged system account) under `[Service]`.",
            }
        )

    if kv.get("NoNewPrivileges", (0, ""))[1].lower() not in {"true", "yes", "1"}:
        findings.append(
            {
                "rule_id": "IAC-SYS-02",
                "control_ref": "CIS-Linux-Hardening / CWE-269",
                "config_type": "systemd",
                "source_file": source_file,
                "line_number": 1,
                "severity": "MEDIUM",
                "title": "systemd unit missing NoNewPrivileges=true",
                "evidence": f"{source_file}: NoNewPrivileges is not enabled",
                "remediation": "Add `NoNewPrivileges=true` under `[Service]` to prevent privilege escalation via setuid binaries.",
            }
        )

    if kv.get("ProtectSystem", (0, ""))[1].lower() not in {"strict", "full"}:
        findings.append(
            {
                "rule_id": "IAC-SYS-03",
                "control_ref": "CIS-Linux-Hardening / CWE-732",
                "config_type": "systemd",
                "source_file": source_file,
                "line_number": 1,
                "severity": "MEDIUM",
                "title": "systemd unit missing ProtectSystem=strict or full",
                "evidence": f"{source_file}: ProtectSystem is not set to strict/full",
                "remediation": "Add `ProtectSystem=strict` and `PrivateTmp=true` under `[Service]`.",
            }
        )

    for ln, line in lines:
        if line.startswith("Environment=") and _SECRET_ENV_RE.search(line):
            findings.append(
                {
                    "rule_id": "IAC-SYS-04",
                    "control_ref": "CWE-798",
                    "config_type": "systemd",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "CRITICAL",
                    "title": "Plaintext secret embedded in systemd Environment= directive",
                    "evidence": f"{source_file}:{ln}: Environment= contains credential-like value",
                    "remediation": "Move secrets to a `0600` file loaded via `EnvironmentFile=` or systemd `LoadCredential=`.",
                }
            )
    return findings


def _audit_nginx(content: str, source_file: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = _strip_comments(content.splitlines())
    lower_all = content.lower()

    if "server_tokens off" not in lower_all:
        findings.append(
            {
                "rule_id": "IAC-NGX-01",
                "control_ref": "CIS-NGINX-2.5.1 / CWE-200",
                "config_type": "nginx",
                "source_file": source_file,
                "line_number": 1,
                "severity": "LOW",
                "title": "Nginx server_tokens not disabled",
                "evidence": f"{source_file}: `server_tokens off;` not found",
                "remediation": "Add `server_tokens off;` in the `http` or `server` block to hide Nginx version banners.",
            }
        )

    for ln, line in lines:
        low = line.lower()
        if "ssl_protocols" in low and re.search(r"\b(sslv2|sslv3|tlsv1(?:\.1)?)\b", low):
            findings.append(
                {
                    "rule_id": "IAC-NGX-02",
                    "control_ref": "CIS-NGINX-4.1.4 / CWE-327",
                    "config_type": "nginx",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "HIGH",
                    "title": "Nginx enables deprecated SSL/TLS protocol versions",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Restrict to modern TLS: `ssl_protocols TLSv1.2 TLSv1.3;`.",
                }
            )
        if re.search(r"\bautoindex\s+on\b", low):
            findings.append(
                {
                    "rule_id": "IAC-NGX-03",
                    "control_ref": "CIS-NGINX-2.5.4 / CWE-548",
                    "config_type": "nginx",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "MEDIUM",
                    "title": "Nginx directory listing (autoindex on) enabled",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Set `autoindex off;` to prevent directory enumeration.",
                }
            )

    if "x-frame-options" not in lower_all and "frame-ancestors" not in lower_all:
        findings.append(
            {
                "rule_id": "IAC-NGX-04",
                "control_ref": "CIS-NGINX-5.3.1 / CWE-1021",
                "config_type": "nginx",
                "source_file": source_file,
                "line_number": 1,
                "severity": "MEDIUM",
                "title": "Nginx missing clickjacking protection header (X-Frame-Options / CSP frame-ancestors)",
                "evidence": f"{source_file}: neither X-Frame-Options nor CSP frame-ancestors configured",
                "remediation": 'Add `add_header X-Frame-Options "DENY" always;` and `add_header X-Content-Type-Options "nosniff" always;`.',
            }
        )

    if "strict-transport-security" not in lower_all and "ssl_certificate" in lower_all:
        findings.append(
            {
                "rule_id": "IAC-NGX-05",
                "control_ref": "CIS-NGINX-4.1.13 / CWE-319",
                "config_type": "nginx",
                "source_file": source_file,
                "line_number": 1,
                "severity": "MEDIUM",
                "title": "TLS-enabled Nginx config missing HSTS header",
                "evidence": f"{source_file}: ssl_certificate configured without Strict-Transport-Security",
                "remediation": 'Add `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`.',
            }
        )
    return findings


def _audit_sshd(content: str, source_file: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for ln, line in _strip_comments(content.splitlines()):
        parts = line.split()
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].lower()
        if key == "permitrootlogin" and val in {"yes", "without-password", "prohibit-password"}:
            sev = "CRITICAL" if val == "yes" else "MEDIUM"
            findings.append(
                {
                    "rule_id": "IAC-SSH-01",
                    "control_ref": "CIS-Linux-5.2.10 / CWE-250",
                    "config_type": "sshd",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": sev,
                    "title": f"SSH PermitRootLogin set to '{parts[1]}'",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Set `PermitRootLogin no` and administer via sudo from a named user account.",
                }
            )
        elif key == "passwordauthentication" and val == "yes":
            findings.append(
                {
                    "rule_id": "IAC-SSH-02",
                    "control_ref": "CIS-Linux-5.2.12 / CWE-307",
                    "config_type": "sshd",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "HIGH",
                    "title": "SSH PasswordAuthentication enabled (brute-force exposure)",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Set `PasswordAuthentication no` and enforce Ed25519 SSH keys.",
                }
            )
        elif key == "permitemptypasswords" and val == "yes":
            findings.append(
                {
                    "rule_id": "IAC-SSH-03",
                    "control_ref": "CIS-Linux-5.2.11 / CWE-287",
                    "config_type": "sshd",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "CRITICAL",
                    "title": "SSH PermitEmptyPasswords enabled",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Set `PermitEmptyPasswords no` immediately.",
                }
            )
        elif key == "x11forwarding" and val == "yes":
            findings.append(
                {
                    "rule_id": "IAC-SSH-04",
                    "control_ref": "CIS-Linux-5.2.6 / CWE-200",
                    "config_type": "sshd",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "LOW",
                    "title": "SSH X11Forwarding enabled on server",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Set `X11Forwarding no` on headless VPS servers.",
                }
            )
    return findings


def _audit_dockerfile(content: str, source_file: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = _strip_comments(content.splitlines())
    last_user: tuple[int, str] | None = None

    for ln, line in lines:
        upper = line.upper()
        if upper.startswith("FROM "):
            img = line.split()[1]
            if img.endswith(":latest") or (":" not in img and "@" not in img and img.lower() != "scratch"):
                findings.append(
                    {
                        "rule_id": "IAC-DOC-01",
                        "control_ref": "CIS-Docker-4.7 / CWE-1104",
                        "config_type": "dockerfile",
                        "source_file": source_file,
                        "line_number": ln,
                        "severity": "MEDIUM",
                        "title": f"Unpinned Docker base image '{img}'",
                        "evidence": f"{source_file}:{ln}: {line}",
                        "remediation": "Pin base image to an explicit version tag or immutable `@sha256:...` digest.",
                    }
                )
        elif upper.startswith("USER "):
            last_user = (ln, line.split()[1].strip())
        elif upper.startswith("ADD ") and ("http://" in line.lower() or "https://" in line.lower()):
            findings.append(
                {
                    "rule_id": "IAC-DOC-02",
                    "control_ref": "CIS-Docker-4.9 / CWE-494",
                    "config_type": "dockerfile",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "HIGH",
                    "title": "Dockerfile uses ADD with remote URL without checksum verification",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Use `COPY` for local files or `curl` + `sha256sum -c` verification.",
                }
            )
        elif upper.startswith("RUN ") and re.search(r"\b(?:curl|wget)\b.+\|\s*(?:sh|bash)\b", line, re.IGNORECASE):
            findings.append(
                {
                    "rule_id": "IAC-DOC-03",
                    "control_ref": "CWE-494",
                    "config_type": "dockerfile",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "HIGH",
                    "title": "Dockerfile pipes remote download directly into shell",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Download the installer, verify its SHA-256 signature, then execute.",
                }
            )
        elif upper.startswith(("ENV ", "ARG ")) and _SECRET_ENV_RE.search(line):
            findings.append(
                {
                    "rule_id": "IAC-DOC-04",
                    "control_ref": "CIS-Docker-4.10 / CWE-798",
                    "config_type": "dockerfile",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "CRITICAL",
                    "title": "Hardcoded secret detected in Dockerfile ENV/ARG",
                    "evidence": f"{source_file}:{ln}: ENV/ARG contains credential-like assignment",
                    "remediation": "Inject secrets at runtime via environment files or BuildKit `--mount=type=secret`.",
                }
            )

    if last_user is None or last_user[1].lower() in {"root", "0"}:
        findings.append(
            {
                "rule_id": "IAC-DOC-05",
                "control_ref": "CIS-Docker-4.1 / CWE-250",
                "config_type": "dockerfile",
                "source_file": source_file,
                "line_number": last_user[0] if last_user else 1,
                "severity": "HIGH",
                "title": "Container runs as root (missing non-root USER instruction)",
                "evidence": f"{source_file}: final USER is {last_user[1] if last_user else '<unset>'}",
                "remediation": "Create a non-root user and switch to it with `USER appuser` before `CMD`/`ENTRYPOINT`.",
            }
        )
    return findings


def _audit_compose_k8s(content: str, source_file: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for ln, line in _strip_comments(content.splitlines()):
        low = line.lower()
        if re.search(r"\bprivileged\s*:\s*true\b", low):
            findings.append(
                {
                    "rule_id": "IAC-CNT-01",
                    "control_ref": "CIS-K8s-5.2.1 / CWE-250",
                    "config_type": "compose_k8s",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "CRITICAL",
                    "title": "Container configured with privileged: true",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Remove `privileged: true` and grant only minimal Linux capabilities.",
                }
            )
        if "/var/run/docker.sock" in low:
            findings.append(
                {
                    "rule_id": "IAC-CNT-02",
                    "control_ref": "CIS-Docker-5.31 / CWE-269",
                    "config_type": "compose_k8s",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "CRITICAL",
                    "title": "Host Docker socket (/var/run/docker.sock) mounted into container",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Remove the Docker socket mount to prevent trivial container-to-host root escape.",
                }
            )
        if re.search(r"\b(?:network_mode|pid)\s*:\s*['\"]?host['\"]?\b", low) or re.search(
            r"\bhost(?:network|pid)\s*:\s*true\b", low
        ):
            findings.append(
                {
                    "rule_id": "IAC-CNT-03",
                    "control_ref": "CIS-K8s-5.2.4 / CWE-284",
                    "config_type": "compose_k8s",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "HIGH",
                    "title": "Container shares host network or PID namespace",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Disable host network/PID sharing and isolate services on a private bridge network.",
                }
            )
        if re.search(r"\ballowprivilegeescalation\s*:\s*true\b", low):
            findings.append(
                {
                    "rule_id": "IAC-CNT-04",
                    "control_ref": "CIS-K8s-5.2.5 / CWE-269",
                    "config_type": "compose_k8s",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "HIGH",
                    "title": "Kubernetes securityContext sets allowPrivilegeEscalation: true",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Set `allowPrivilegeEscalation: false` and `runAsNonRoot: true`.",
                }
            )
        if re.search(r"0\.0\.0\.0:(?:5432|3306|6379|27017)\b", low):
            findings.append(
                {
                    "rule_id": "IAC-CNT-05",
                    "control_ref": "CWE-668",
                    "config_type": "compose_k8s",
                    "source_file": source_file,
                    "line_number": ln,
                    "severity": "HIGH",
                    "title": "Database/cache port bound publicly to 0.0.0.0",
                    "evidence": f"{source_file}:{ln}: {line}",
                    "remediation": "Bind internal database/cache ports to `127.0.0.1` only.",
                }
            )
    return findings


def _evaluate_single_config(content: str, source_file: str, config_type: str) -> list[dict[str, Any]]:
    if config_type == "systemd":
        return _audit_systemd(content, source_file)
    if config_type == "nginx":
        return _audit_nginx(content, source_file)
    if config_type == "sshd":
        return _audit_sshd(content, source_file)
    if config_type == "dockerfile":
        return _audit_dockerfile(content, source_file)
    if config_type == "compose_k8s":
        return _audit_compose_k8s(content, source_file)
    raise ValueError(f"Unsupported config_type: {config_type}")


def _persist_iac_results(
    target: str,
    config_types: Sequence[str],
    files_scanned: int,
    findings: Sequence[dict[str, Any]],
    db_path: str | None = None,
) -> dict[str, Any]:
    init_iac_db(db_path)
    now = _utc_now_iso()
    posture = _compute_hardening_score(findings)
    persisted: list[dict[str, Any]] = []

    with _db_conn(db_path, row_factory=True) as conn:
        for f in findings:
            fp = _make_fingerprint(
                f["rule_id"],
                f["config_type"],
                f["source_file"],
                str(f.get("line_number", 0)),
            )
            existing = conn.execute(
                "SELECT id, occurrences, status FROM iac_audit_findings WHERE fingerprint = ?",
                (fp,),
            ).fetchone()
            if existing:
                new_occ = int(existing["occurrences"]) + 1
                conn.execute(
                    """
                    UPDATE iac_audit_findings
                    SET severity = ?, title = ?, evidence = ?, remediation = ?,
                        occurrences = ?, last_seen = ?
                    WHERE id = ?
                    """,
                    (
                        f["severity"],
                        f["title"],
                        f["evidence"],
                        f["remediation"],
                        new_occ,
                        now,
                        existing["id"],
                    ),
                )
                persisted.append(
                    {
                        **f,
                        "id": int(existing["id"]),
                        "fingerprint": fp,
                        "status": str(existing["status"]),
                        "occurrences": new_occ,
                    }
                )
            else:
                cur = conn.execute(
                    """
                    INSERT INTO iac_audit_findings (
                        fingerprint, rule_id, control_ref, config_type, source_file,
                        line_number, severity, title, evidence, remediation,
                        status, triage_note, occurrences, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', '', 1, ?, ?)
                    """,
                    (
                        fp,
                        f["rule_id"],
                        f["control_ref"],
                        f["config_type"],
                        f["source_file"],
                        int(f.get("line_number", 0)),
                        f["severity"],
                        f["title"],
                        f["evidence"],
                        f["remediation"],
                        now,
                        now,
                    ),
                )
                persisted.append(
                    {
                        **f,
                        "id": int(cur.lastrowid),
                        "fingerprint": fp,
                        "status": "open",
                        "occurrences": 1,
                    }
                )

        run_cur = conn.execute(
            """
            INSERT INTO iac_audit_runs (
                target, config_types, files_scanned, findings_count,
                hardening_score, hardening_grade, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target,
                ",".join(sorted(set(config_types))) or "none",
                files_scanned,
                len(persisted),
                posture["score"],
                posture["grade"],
                now,
            ),
        )
        run_id = int(run_cur.lastrowid)

    return {
        "run_id": run_id,
        "target": target,
        "config_types": sorted(set(config_types)),
        "files_scanned": files_scanned,
        "findings_count": len(persisted),
        "hardening_score": posture["score"],
        "hardening_grade": posture["grade"],
        "findings": persisted,
        "created_at": now,
    }


def audit_config_content(
    filename: str,
    content: str,
    *,
    config_type: str | None = None,
    target: str = "inline-config",
    db_path: str | None = None,
) -> dict[str, Any]:
    """Audit a single IaC/Linux service config string and persist results."""
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("filename is required")
    if not isinstance(content, str):
        raise TypeError("content must be a string")
    if len(content.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ValueError("Configuration exceeds maximum allowed size (1 MiB)")

    resolved_type = (config_type or "").strip().lower() or detect_config_type(filename, content)
    if resolved_type not in VALID_CONFIG_TYPES:
        raise ValueError(
            f"Unsupported config_type '{resolved_type}'. Allowed: {', '.join(sorted(VALID_CONFIG_TYPES))}"
        )

    findings = _evaluate_single_config(content, filename, resolved_type)
    return _persist_iac_results(target, [resolved_type], 1, findings, db_path=db_path)


def audit_iac_directory(
    target_dir: str,
    *,
    allowed_root: str | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Safely scan a directory for systemd, Nginx, sshd, Dockerfile, and Compose/K8s configs."""
    if not isinstance(target_dir, str) or not target_dir.strip():
        raise ValueError("target_dir is required")

    resolved_target = Path(target_dir).resolve()
    if allowed_root:
        resolved_root = Path(allowed_root).resolve()
        if not resolved_target.is_relative_to(resolved_root):
            raise ValueError("target_dir is outside the allowed audit root")
    if not resolved_target.exists() or not resolved_target.is_dir():
        raise ValueError(f"Directory does not exist: {target_dir}")

    findings: list[dict[str, Any]] = []
    types_seen: list[str] = []
    scanned = 0

    for root, dirs, files in os.walk(resolved_target):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        for fname in sorted(files):
            if scanned >= MAX_SCAN_FILES:
                break
            fpath = Path(root) / fname
            if fpath.is_symlink() or fpath.stat().st_size > MAX_CONFIG_BYTES:
                continue
            low = fname.lower()
            is_candidate = (
                low.endswith((".service", ".conf", ".dockerfile", ".yml", ".yaml"))
                or low == "dockerfile"
                or low.startswith("dockerfile.")
                or "sshd_config" in low
            )
            if not is_candidate:
                continue

            text = fpath.read_text(encoding="utf-8", errors="replace")
            try:
                cfg_type = detect_config_type(fname, text)
            except ValueError:
                continue

            rel_path = str(fpath.relative_to(resolved_target))
            scanned += 1
            types_seen.append(cfg_type)
            findings.extend(_evaluate_single_config(text, rel_path, cfg_type))

    return _persist_iac_results(str(resolved_target), types_seen, scanned, findings, db_path=db_path)


def list_iac_findings(
    *,
    status: str | None = None,
    severity: str | None = None,
    config_type: str | None = None,
    limit: int = 100,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """List persisted IaC hardening findings with optional filters."""
    init_iac_db(db_path)
    safe_limit = max(1, min(int(limit), 500))
    status_val = status.lower() if status else None
    sev_val = severity.upper() if severity else None
    type_val = config_type.lower() if config_type else None

    with _db_conn(db_path, row_factory=True) as conn:
        rows = conn.execute(
            """
            SELECT id, fingerprint, rule_id, control_ref, config_type, source_file,
                   line_number, severity, title, evidence, remediation,
                   status, triage_note, occurrences, first_seen, last_seen
            FROM iac_audit_findings
            WHERE (? IS NULL OR status = ?)
              AND (? IS NULL OR severity = ?)
              AND (? IS NULL OR config_type = ?)
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END,
                last_seen DESC
            LIMIT ?
            """,
            (status_val, status_val, sev_val, sev_val, type_val, type_val, safe_limit),
        ).fetchall()
    return [dict(r) for r in rows]


def update_iac_finding_status(
    finding_id: int,
    new_status: str,
    triage_note: str = "",
    db_path: str | None = None,
) -> dict[str, Any]:
    """Update triage status of a persisted IaC finding."""
    if new_status not in VALID_TRIAGE_STATUSES:
        raise ValueError(
            f"Invalid status '{new_status}'. Allowed: {', '.join(sorted(VALID_TRIAGE_STATUSES))}"
        )
    init_iac_db(db_path)
    now = _utc_now_iso()
    with _db_conn(db_path, row_factory=True) as conn:
        cur = conn.execute(
            """
            UPDATE iac_audit_findings
            SET status = ?, triage_note = ?, last_seen = ?
            WHERE id = ?
            """,
            (new_status, triage_note.strip()[:500], now, int(finding_id)),
        )
        if cur.rowcount == 0:
            raise ValueError(f"IaC finding {finding_id} not found")
        row = conn.execute(
            "SELECT * FROM iac_audit_findings WHERE id = ?",
            (int(finding_id),),
        ).fetchone()
    return dict(row)


def get_iac_summary(db_path: str | None = None) -> dict[str, Any]:
    """Aggregate IaC & Linux hardening posture, open counts, and config breakdown."""
    init_iac_db(db_path)
    with _db_conn(db_path, row_factory=True) as conn:
        total_runs = int(conn.execute("SELECT COUNT(*) FROM iac_audit_runs").fetchone()[0])
        total_findings = int(conn.execute("SELECT COUNT(*) FROM iac_audit_findings").fetchone()[0])
        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM iac_audit_findings GROUP BY status"
        ).fetchall()
        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM iac_audit_findings WHERE status = 'open' GROUP BY severity"
        ).fetchall()
        type_rows = conn.execute(
            "SELECT config_type, COUNT(*) AS cnt FROM iac_audit_findings GROUP BY config_type"
        ).fetchall()
        latest_run = conn.execute(
            """
            SELECT id, target, config_types, files_scanned, findings_count,
                   hardening_score, hardening_grade, created_at
            FROM iac_audit_runs
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()

    return {
        "total_runs": total_runs,
        "total_findings": total_findings,
        "by_status": {str(r["status"]): int(r["cnt"]) for r in status_rows},
        "open_by_severity": {str(r["severity"]): int(r["cnt"]) for r in sev_rows},
        "by_config_type": {str(r["config_type"]): int(r["cnt"]) for r in type_rows},
        "latest_run": dict(latest_run) if latest_run else None,
    }

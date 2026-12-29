"""RT-14: Threat Modeling & Compliance Gap Mapper (STRIDE + NIST/ISO/SOC2/ASVS).

Deterministically maps authorized Red Teaming findings to STRIDE threat
categories and enterprise compliance controls (NIST CSF 2.0, ISO/IEC 27001:2022,
SOC 2, and OWASP ASVS v4.0), computes compliance readiness scores (0-100),
prioritizes control gaps, persists assessments in SQLite (WAL mode), and emits
EventBus alerts on significant compliance gaps.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set

import database

SUPPORTED_FRAMEWORKS: tuple[str, ...] = (
    "NIST_CSF_2",
    "ISO_27001_2022",
    "SOC2",
    "OWASP_ASVS_4",
)

STRIDE_CATEGORIES: tuple[str, ...] = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
)

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 14,
    "MEDIUM": 7,
    "LOW": 3,
    "INFO": 1,
}

# Deterministic mapping rules by normalized category / keyword
CONTROL_CATALOG: Dict[str, Dict[str, Any]] = {
    "sql_injection": {
        "stride": "Tampering",
        "controls": {
            "NIST_CSF_2": ["PR.DS-01", "PR.PS-06"],
            "ISO_27001_2022": ["A.8.28"],
            "SOC2": ["CC6.1", "CC8.1"],
            "OWASP_ASVS_4": ["V5.3.4"],
        },
        "remediation": "Use parameterized queries/ORM bindings and strict input validation.",
    },
    "prompt_injection": {
        "stride": "Elevation of Privilege",
        "controls": {
            "NIST_CSF_2": ["GV.RM-01", "PR.PS-06"],
            "ISO_27001_2022": ["A.8.25", "A.8.28"],
            "SOC2": ["CC6.1", "CC7.2"],
            "OWASP_ASVS_4": ["V5.1.1"],
        },
        "remediation": "Isolate untrusted content from system instructions and enforce tool allowlists.",
    },
    "secret_exposure": {
        "stride": "Information Disclosure",
        "controls": {
            "NIST_CSF_2": ["PR.AA-01", "PR.DS-01"],
            "ISO_27001_2022": ["A.5.17", "A.8.24"],
            "SOC2": ["CC6.1", "CC6.7"],
            "OWASP_ASVS_4": ["V6.4.1"],
        },
        "remediation": "Rotate exposed credentials immediately and move secrets to a vault/env manager.",
    },
    "broken_auth": {
        "stride": "Spoofing",
        "controls": {
            "NIST_CSF_2": ["PR.AA-01", "PR.AA-03"],
            "ISO_27001_2022": ["A.5.15", "A.8.5"],
            "SOC2": ["CC6.1", "CC6.2"],
            "OWASP_ASVS_4": ["V2.1.1", "V3.2.1"],
        },
        "remediation": "Enforce MFA, short-lived signed tokens, and strict login rate limiting.",
    },
    "ssrf": {
        "stride": "Information Disclosure",
        "controls": {
            "NIST_CSF_2": ["PR.IR-01", "PR.PS-06"],
            "ISO_27001_2022": ["A.8.20", "A.8.28"],
            "SOC2": ["CC6.6"],
            "OWASP_ASVS_4": ["V12.6.1"],
        },
        "remediation": "Restrict egress to allowlisted domains and block RFC1918/metadata IPs.",
    },
    "xss": {
        "stride": "Tampering",
        "controls": {
            "NIST_CSF_2": ["PR.PS-06"],
            "ISO_27001_2022": ["A.8.28"],
            "SOC2": ["CC6.1", "CC8.1"],
            "OWASP_ASVS_4": ["V5.3.3"],
        },
        "remediation": "Apply context-aware output encoding and enforce strict CSP headers.",
    },
    "excessive_agency": {
        "stride": "Elevation of Privilege",
        "controls": {
            "NIST_CSF_2": ["PR.AA-05"],
            "ISO_27001_2022": ["A.5.15", "A.8.2"],
            "SOC2": ["CC6.3"],
            "OWASP_ASVS_4": ["V4.1.1"],
        },
        "remediation": "Apply least privilege and require Human-in-the-Loop approval for high-risk actions.",
    },
    "tls_weakness": {
        "stride": "Information Disclosure",
        "controls": {
            "NIST_CSF_2": ["PR.DS-02"],
            "ISO_27001_2022": ["A.8.24"],
            "SOC2": ["CC6.7"],
            "OWASP_ASVS_4": ["V9.1.1"],
        },
        "remediation": "Enforce TLS 1.2+/1.3 with automated certificate renewal and HSTS.",
    },
    "missing_logging": {
        "stride": "Repudiation",
        "controls": {
            "NIST_CSF_2": ["DE.CM-01", "DE.AE-02"],
            "ISO_27001_2022": ["A.8.15"],
            "SOC2": ["CC7.2"],
            "OWASP_ASVS_4": ["V7.1.1"],
        },
        "remediation": "Enable tamper-evident structured audit logging with centralized retention.",
    },
    "dos_exposure": {
        "stride": "Denial of Service",
        "controls": {
            "NIST_CSF_2": ["PR.IR-04"],
            "ISO_27001_2022": ["A.8.6"],
            "SOC2": ["A1.2"],
            "OWASP_ASVS_4": ["V11.1.4"],
        },
        "remediation": "Add request rate limits, bounded concurrency, and upstream timeouts.",
    },
    "misconfiguration": {
        "stride": "Elevation of Privilege",
        "controls": {
            "NIST_CSF_2": ["PR.PS-01"],
            "ISO_27001_2022": ["A.8.9"],
            "SOC2": ["CC6.6", "CC8.1"],
            "OWASP_ASVS_4": ["V14.2.1"],
        },
        "remediation": "Harden service configurations, close unnecessary ports, and enforce baselines.",
    },
}

KEYWORD_ALIASES: tuple[tuple[str, str], ...] = (
    ("sqli", "sql_injection"),
    ("sql", "sql_injection"),
    ("prompt", "prompt_injection"),
    ("injection", "prompt_injection"),
    ("secret", "secret_exposure"),
    ("credential", "secret_exposure"),
    ("token", "secret_exposure"),
    ("apikey", "secret_exposure"),
    ("auth", "broken_auth"),
    ("jwt", "broken_auth"),
    ("ssrf", "ssrf"),
    ("xss", "xss"),
    ("script", "xss"),
    ("agency", "excessive_agency"),
    ("privilege", "excessive_agency"),
    ("tls", "tls_weakness"),
    ("ssl", "tls_weakness"),
    ("cert", "tls_weakness"),
    ("log", "missing_logging"),
    ("audit", "missing_logging"),
    ("dos", "dos_exposure"),
    ("rate_limit", "dos_exposure"),
)


def list_supported_frameworks() -> Dict[str, Any]:
    """Return supported compliance frameworks, STRIDE taxonomy, and mapping categories."""
    return {
        "frameworks": list(SUPPORTED_FRAMEWORKS),
        "stride_categories": list(STRIDE_CATEGORIES),
        "finding_categories": sorted(CONTROL_CATALOG.keys()),
    }


def _resolve_category_key(category: str, title: str) -> str:
    norm_cat = (category or "").strip().lower().replace("-", "_").replace(" ", "_")
    if norm_cat in CONTROL_CATALOG:
        return norm_cat
    combined = f"{norm_cat} {(title or '').lower()}"
    for keyword, mapped_key in KEYWORD_ALIASES:
        if keyword in combined:
            return mapped_key
    return "misconfiguration"


def _posture_for_score(score: int) -> str:
    if score >= 85:
        return "AUDIT_READY"
    if score >= 65:
        return "MINOR_GAPS"
    if score >= 40:
        return "SIGNIFICANT_GAPS"
    return "NON_COMPLIANT"


def map_findings_to_compliance(
    findings: List[Dict[str, Any]],
    frameworks: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Map red-team findings to STRIDE and selected compliance frameworks."""
    if not findings:
        raise ValueError("At least one finding is required.")

    if frameworks is None:
        selected_frameworks = list(SUPPORTED_FRAMEWORKS)
    else:
        selected_frameworks = []
        seen_fw: Set[str] = set()
        for fw in frameworks:
            clean_fw = str(fw).strip().upper()
            if clean_fw not in SUPPORTED_FRAMEWORKS:
                raise ValueError(
                    f"Unsupported framework '{clean_fw}'. "
                    f"Supported: {list(SUPPORTED_FRAMEWORKS)}"
                )
            if clean_fw not in seen_fw:
                seen_fw.add(clean_fw)
                selected_frameworks.append(clean_fw)
        if not selected_frameworks:
            raise ValueError("At least one valid framework must be selected.")

    stride_breakdown: Dict[str, Dict[str, Any]] = {
        s: {"open_count": 0, "resolved_count": 0, "finding_ids": []}
        for s in STRIDE_CATEGORIES
    }
    framework_impacts: Dict[str, Dict[str, Any]] = {
        fw: {"impacted_controls": {}, "penalty": 0, "open_findings": 0}
        for fw in selected_frameworks
    }

    mapped_findings: List[Dict[str, Any]] = []
    open_count = 0
    resolved_count = 0

    for idx, raw in enumerate(findings, start=1):
        fid = str(raw.get("finding_id", f"F-{idx:03d}")).strip() or f"F-{idx:03d}"
        title = str(raw.get("title", "")).strip()
        if not title:
            raise ValueError(f"Finding '{fid}' must have a non-empty title.")

        severity = str(raw.get("severity", "MEDIUM")).strip().upper()
        if severity not in SEVERITY_WEIGHTS:
            raise ValueError(
                f"Invalid severity '{severity}' on finding '{fid}'. "
                f"Must be one of: {sorted(SEVERITY_WEIGHTS.keys())}"
            )

        status_val = str(raw.get("status", "open")).strip().lower() or "open"
        is_open = status_val not in ("resolved", "closed", "remediated", "false_positive")

        cat_key = _resolve_category_key(str(raw.get("category", "")), title)
        rule = CONTROL_CATALOG[cat_key]
        stride_cat = rule["stride"]

        controls_for_finding = {
            fw: list(rule["controls"].get(fw, []))
            for fw in selected_frameworks
        }

        mapped_findings.append(
            {
                "finding_id": fid,
                "title": title,
                "normalized_category": cat_key,
                "severity": severity,
                "status": status_val,
                "stride": stride_cat,
                "controls": controls_for_finding,
                "remediation": rule["remediation"],
            }
        )

        if is_open:
            open_count += 1
            stride_breakdown[stride_cat]["open_count"] += 1
            stride_breakdown[stride_cat]["finding_ids"].append(fid)
            weight = SEVERITY_WEIGHTS[severity]
            for fw in selected_frameworks:
                fw_controls = controls_for_finding[fw]
                if fw_controls:
                    framework_impacts[fw]["open_findings"] += 1
                    framework_impacts[fw]["penalty"] += weight
                    for ctrl in fw_controls:
                        entry = framework_impacts[fw]["impacted_controls"].setdefault(
                            ctrl,
                            {
                                "framework": fw,
                                "control_id": ctrl,
                                "finding_count": 0,
                                "max_severity_weight": 0,
                                "finding_ids": [],
                            },
                        )
                        entry["finding_count"] += 1
                        entry["max_severity_weight"] = max(entry["max_severity_weight"], weight)
                        entry["finding_ids"].append(fid)
        else:
            resolved_count += 1
            stride_breakdown[stride_cat]["resolved_count"] += 1

    framework_gaps: Dict[str, Any] = {}
    all_priority_controls: List[Dict[str, Any]] = []
    scores: List[int] = []

    for fw in selected_frameworks:
        data = framework_impacts[fw]
        readiness = max(0, 100 - data["penalty"])
        scores.append(readiness)
        controls_list = sorted(
            data["impacted_controls"].values(),
            key=lambda c: (-c["max_severity_weight"], -c["finding_count"], c["control_id"]),
        )
        all_priority_controls.extend(controls_list)
        framework_gaps[fw] = {
            "readiness_score": readiness,
            "audit_posture": _posture_for_score(readiness),
            "open_findings": data["open_findings"],
            "impacted_control_count": len(controls_list),
            "impacted_controls": controls_list,
        }

    overall_score = int(round(sum(scores) / len(scores))) if scores else 100
    all_priority_controls.sort(
        key=lambda c: (-c["max_severity_weight"], -c["finding_count"], c["framework"], c["control_id"])
    )

    return {
        "frameworks": selected_frameworks,
        "finding_count": len(findings),
        "open_gap_count": open_count,
        "resolved_count": resolved_count,
        "overall_readiness_score": overall_score,
        "audit_posture": _posture_for_score(overall_score),
        "stride_breakdown": stride_breakdown,
        "framework_gaps": framework_gaps,
        "priority_controls": all_priority_controls[:12],
        "mapped_findings": mapped_findings,
    }


class RedTeamComplianceMapper:
    """SQLite-backed STRIDE & Compliance Gap assessment engine."""

    def __init__(self, db_path: Optional[str] = None, event_bus: Any = None) -> None:
        self._explicit_db_path = db_path
        self._event_bus = event_bus

    def _db_path(self) -> str:
        return self._explicit_db_path or database.DB_NAME

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path())
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def init_tables(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS redteam_compliance_assessments (
                    assessment_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    frameworks_json TEXT NOT NULL,
                    finding_count INTEGER NOT NULL,
                    open_gap_count INTEGER NOT NULL,
                    overall_readiness_score INTEGER NOT NULL,
                    audit_posture TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_rt_compliance_engagement
                ON redteam_compliance_assessments(engagement_id, created_at)
                """
            )

    def assess_and_store(
        self,
        engagement_id: str,
        title: str,
        findings: List[Dict[str, Any]],
        frameworks: Optional[Iterable[str]] = None,
        created_by: str = "system",
    ) -> Dict[str, Any]:
        eng = (engagement_id or "").strip()
        clean_title = (title or "").strip()
        if not eng:
            raise ValueError("engagement_id is required.")
        if not clean_title:
            raise ValueError("title is required.")

        report = map_findings_to_compliance(findings, frameworks=frameworks)
        self.init_tables()

        assessment_id = f"comp-{uuid.uuid4().hex[:12]}"
        created_at = datetime.now(timezone.utc).isoformat()
        actor = (created_by or "system").strip() or "system"

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO redteam_compliance_assessments (
                    assessment_id, engagement_id, title, frameworks_json,
                    finding_count, open_gap_count, overall_readiness_score,
                    audit_posture, report_json, created_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assessment_id,
                    eng,
                    clean_title,
                    json.dumps(report["frameworks"]),
                    report["finding_count"],
                    report["open_gap_count"],
                    report["overall_readiness_score"],
                    report["audit_posture"],
                    json.dumps(report),
                    created_at,
                    actor,
                ),
            )

        if self._event_bus is not None and report["audit_posture"] in (
            "SIGNIFICANT_GAPS",
            "NON_COMPLIANT",
        ):
            try:
                self._event_bus.emit_sync(
                    event_type="redteam_compliance_gap_alert",
                    source="RedTeamComplianceMapper",
                    message=(
                        f"Compliance assessment {assessment_id} ({clean_title}): "
                        f"readiness {report['overall_readiness_score']}/100 "
                        f"({report['audit_posture']}, {report['open_gap_count']} open gaps)"
                    ),
                    level="warning",
                    meta={
                        "assessment_id": assessment_id,
                        "engagement_id": eng,
                        "overall_readiness_score": report["overall_readiness_score"],
                        "audit_posture": report["audit_posture"],
                        "open_gap_count": report["open_gap_count"],
                    },
                )
            except Exception:
                pass

        return {
            "assessment_id": assessment_id,
            "engagement_id": eng,
            "title": clean_title,
            "created_at": created_at,
            "created_by": actor,
            **report,
        }

    def list_assessments(
        self,
        engagement_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        self.init_tables()
        safe_limit = max(1, min(int(limit), 200))
        eng = (engagement_id or "").strip()

        with self._connect() as conn:
            if eng:
                rows = conn.execute(
                    """
                    SELECT assessment_id, engagement_id, title, frameworks_json,
                           finding_count, open_gap_count, overall_readiness_score,
                           audit_posture, created_at, created_by
                    FROM redteam_compliance_assessments
                    WHERE engagement_id = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (eng, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT assessment_id, engagement_id, title, frameworks_json,
                           finding_count, open_gap_count, overall_readiness_score,
                           audit_posture, created_at, created_by
                    FROM redteam_compliance_assessments
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["frameworks"] = json.loads(item.pop("frameworks_json"))
            results.append(item)
        return results

    def get_assessment(self, assessment_id: str) -> Optional[Dict[str, Any]]:
        self.init_tables()
        clean_id = (assessment_id or "").strip()
        if not clean_id:
            return None

        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM redteam_compliance_assessments WHERE assessment_id = ?",
                (clean_id,),
            ).fetchone()
            if row is None:
                return None

        report = json.loads(row["report_json"])
        return {
            "assessment_id": row["assessment_id"],
            "engagement_id": row["engagement_id"],
            "title": row["title"],
            "created_at": row["created_at"],
            "created_by": row["created_by"],
            **report,
        }

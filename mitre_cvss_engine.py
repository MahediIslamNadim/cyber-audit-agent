"""MITRE ATT&CK / ATLAS Tagger & CVSS v3.1 Exploitability Scoring Engine (RT-3).

Provides deterministic, offline, standard-library-only:
- Official FIRST CVSS v3.1 Base Score calculation and vector parsing/validation
- MITRE ATT&CK Enterprise & MITRE ATLAS technique/tactic tagging for red-team and
  defensive security audit findings
- Exploitability Priority Scoring (0-100, P0-P4) combining CVSS with exposure context
- Finding enrichment and ATT&CK tactic/technique matrix aggregation
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Sequence, Tuple

# --- Official FIRST CVSS v3.1 Metric Weights ---

_AV_WEIGHTS: Dict[str, float] = {
    "N": 0.85,  # Network
    "A": 0.62,  # Adjacent
    "L": 0.55,  # Local
    "P": 0.20,  # Physical
}

_AC_WEIGHTS: Dict[str, float] = {
    "L": 0.77,  # Low
    "H": 0.44,  # High
}

_PR_WEIGHTS_UNCHANGED: Dict[str, float] = {
    "N": 0.85,  # None
    "L": 0.62,  # Low
    "H": 0.27,  # High
}

_PR_WEIGHTS_CHANGED: Dict[str, float] = {
    "N": 0.85,  # None
    "L": 0.68,  # Low
    "H": 0.50,  # High
}

_UI_WEIGHTS: Dict[str, float] = {
    "N": 0.85,  # None
    "R": 0.62,  # Required
}

_CIA_WEIGHTS: Dict[str, float] = {
    "N": 0.00,  # None
    "L": 0.22,  # Low
    "H": 0.56,  # High
}

_VALID_SCOPE = {"U", "C"}
_REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _cvss_roundup(value: float) -> float:
    """Official FIRST CVSS v3.1 Roundup function avoiding IEEE-754 drift."""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss_severity_rating(score: float) -> str:
    """Map CVSS v3.1 numeric score (0.0-10.0) to qualitative severity rating."""
    if score <= 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def parse_cvss_v31_vector(vector: str) -> Dict[str, str]:
    """Parse and validate a CVSS v3.1 base vector string.

    Accepts both full form (`CVSS:3.1/AV:N/...`) and shorthand (`AV:N/...`).
    Raises ValueError on malformed or missing base metrics.
    """
    if not isinstance(vector, str) or not vector.strip():
        raise ValueError("CVSS v3.1 vector must be a non-empty string.")

    cleaned = vector.strip().upper()
    if cleaned.startswith("CVSS:"):
        parts = cleaned.split("/")
        if parts[0] != "CVSS:3.1":
            raise ValueError(f"Unsupported CVSS version prefix: {parts[0]} (expected CVSS:3.1).")
        metric_parts = parts[1:]
    else:
        metric_parts = cleaned.split("/")

    metrics: Dict[str, str] = {}
    for token in metric_parts:
        if ":" not in token:
            raise ValueError(f"Invalid CVSS metric token: '{token}'.")
        key, val = token.split(":", 1)
        key = key.strip()
        val = val.strip()
        if key in metrics:
            raise ValueError(f"Duplicate CVSS metric: '{key}'.")
        metrics[key] = val

    missing = [m for m in _REQUIRED_METRICS if m not in metrics]
    if missing:
        raise ValueError(f"Missing required CVSS v3.1 base metrics: {', '.join(missing)}.")

    if metrics["AV"] not in _AV_WEIGHTS:
        raise ValueError(f"Invalid AV value: {metrics['AV']}.")
    if metrics["AC"] not in _AC_WEIGHTS:
        raise ValueError(f"Invalid AC value: {metrics['AC']}.")
    if metrics["PR"] not in _PR_WEIGHTS_UNCHANGED:
        raise ValueError(f"Invalid PR value: {metrics['PR']}.")
    if metrics["UI"] not in _UI_WEIGHTS:
        raise ValueError(f"Invalid UI value: {metrics['UI']}.")
    if metrics["S"] not in _VALID_SCOPE:
        raise ValueError(f"Invalid S value: {metrics['S']}.")
    for cia_key in ("C", "I", "A"):
        if metrics[cia_key] not in _CIA_WEIGHTS:
            raise ValueError(f"Invalid {cia_key} value: {metrics[cia_key]}.")

    return {k: metrics[k] for k in _REQUIRED_METRICS}


def format_cvss_v31_vector(metrics: Dict[str, str]) -> str:
    """Format validated metrics dict into canonical CVSS:3.1/... string."""
    return "CVSS:3.1/" + "/".join(f"{k}:{metrics[k]}" for k in _REQUIRED_METRICS)


@dataclass
class CVSSResult:
    vector: str
    base_score: float
    severity: str
    impact_subscore: float
    exploitability_subscore: float
    metrics: Dict[str, str]
    vector_source: str = "explicit"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def calculate_cvss_v31(vector: str, vector_source: str = "explicit") -> CVSSResult:
    """Calculate official FIRST CVSS v3.1 Base Score and subscores."""
    metrics = parse_cvss_v31_vector(vector)
    canonical = format_cvss_v31_vector(metrics)

    av = _AV_WEIGHTS[metrics["AV"]]
    ac = _AC_WEIGHTS[metrics["AC"]]
    pr = (
        _PR_WEIGHTS_CHANGED[metrics["PR"]]
        if metrics["S"] == "C"
        else _PR_WEIGHTS_UNCHANGED[metrics["PR"]]
    )
    ui = _UI_WEIGHTS[metrics["UI"]]
    c_val = _CIA_WEIGHTS[metrics["C"]]
    i_val = _CIA_WEIGHTS[metrics["I"]]
    a_val = _CIA_WEIGHTS[metrics["A"]]

    iss = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    if metrics["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif metrics["S"] == "U":
        base_score = _cvss_roundup(min(impact + exploitability, 10.0))
    else:
        base_score = _cvss_roundup(min(1.08 * (impact + exploitability), 10.0))

    return CVSSResult(
        vector=canonical,
        base_score=base_score,
        severity=cvss_severity_rating(base_score),
        impact_subscore=round(max(impact, 0.0), 2),
        exploitability_subscore=round(exploitability, 2),
        metrics=metrics,
        vector_source=vector_source,
    )


def calculate_exploitability_priority(
    cvss: CVSSResult,
    *,
    internet_facing: bool = False,
    known_exploited: bool = False,
    poc_available: bool = False,
) -> Dict[str, Any]:
    """Compute a 0-100 Red Team Exploitability Priority score and P0-P4 tier."""
    # Base contribution: 70% CVSS base score, 15% exploitability subscore (max 3.89)
    base_component = (cvss.base_score / 10.0) * 70.0
    exploit_norm = min(cvss.exploitability_subscore / 3.89, 1.0)
    exploit_component = exploit_norm * 15.0

    modifiers: List[str] = []
    bonus = 0.0
    if internet_facing:
        bonus += 6.0
        modifiers.append("internet_facing (+6)")
    if poc_available:
        bonus += 4.0
        modifiers.append("poc_available (+4)")
    if known_exploited:
        bonus += 10.0
        modifiers.append("known_exploited_kev (+10)")

    # Zero-impact findings should remain priority 0
    if cvss.base_score <= 0.0:
        score = 0
    else:
        score = min(100, max(1, round(base_component + exploit_component + bonus)))

    if score >= 85:
        tier = "P0-IMMEDIATE"
    elif score >= 70:
        tier = "P1-URGENT"
    elif score >= 50:
        tier = "P2-HIGH"
    elif score >= 25:
        tier = "P3-MEDIUM"
    else:
        tier = "P4-LOW"

    return {
        "score": score,
        "tier": tier,
        "modifiers": modifiers,
    }


# --- Curated MITRE ATT&CK Enterprise & ATLAS Catalog ---

@dataclass(frozen=True)
class MitreRule:
    technique_id: str
    name: str
    tactic: str
    framework: str
    url: str
    default_cvss_vector: str
    keywords: Tuple[str, ...]
    cwe_ids: Tuple[str, ...] = ()


MITRE_ATTACK_CATALOG: Tuple[MitreRule, ...] = (
    MitreRule(
        technique_id="T1190",
        name="Exploit Public-Facing Application",
        tactic="Initial Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1190/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        keywords=(
            "sql injection",
            "sqli",
            "rce",
            "remote code execution",
            "ssrf",
            "server-side request forgery",
            "xxe",
            "deserialization",
            "pickle.loads",
            "yaml.load",
            "template injection",
            "ssti",
        ),
        cwe_ids=("CWE-89", "CWE-94", "CWE-918", "CWE-502", "CWE-611"),
    ),
    MitreRule(
        technique_id="T1059",
        name="Command and Scripting Interpreter",
        tactic="Execution",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1059/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        keywords=(
            "command injection",
            "os.system",
            "shell=true",
            "subprocess",
            "eval(",
            "exec(",
            "arbitrary command",
            "code injection",
        ),
        cwe_ids=("CWE-78", "CWE-77", "CWE-95"),
    ),
    MitreRule(
        technique_id="T1552.001",
        name="Unsecured Credentials: Credentials In Files",
        tactic="Credential Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1552/001/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        keywords=(
            "hardcoded secret",
            "hardcoded password",
            "api key",
            "private key",
            ".env",
            "secret leak",
            "credential leak",
            "aws_secret",
            "bearer token",
        ),
        cwe_ids=("CWE-798", "CWE-259", "CWE-321", "CWE-522"),
    ),
    MitreRule(
        technique_id="T1552.005",
        name="Unsecured Credentials: Cloud Instance Metadata API",
        tactic="Credential Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1552/005/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        keywords=(
            "169.254.169.254",
            "imds",
            "instance metadata",
            "cloud metadata",
            "metadata.google.internal",
        ),
        cwe_ids=("CWE-918",),
    ),
    MitreRule(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="Initial Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1078/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        keywords=(
            "broken authentication",
            "default credential",
            "default password",
            "jwt",
            "auth bypass",
            "authentication bypass",
            "idor",
            "privilege bypass",
        ),
        cwe_ids=("CWE-287", "CWE-306", "CWE-639", "CWE-347"),
    ),
    MitreRule(
        technique_id="T1539",
        name="Steal Web Session Cookie",
        tactic="Credential Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1539/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        keywords=(
            "httponly",
            "samesite",
            "session cookie",
            "insecure cookie",
            "cookie flag",
            "session hijacking",
        ),
        cwe_ids=("CWE-614", "CWE-1004", "CWE-384"),
    ),
    MitreRule(
        technique_id="T1189",
        name="Drive-by Compromise",
        tactic="Initial Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1189/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        keywords=(
            "xss",
            "cross-site scripting",
            "content-security-policy",
            "missing csp",
            "clickjacking",
            "x-frame-options",
            "wildcard cors",
            "cors misconfiguration",
        ),
        cwe_ids=("CWE-79", "CWE-1021", "CWE-942"),
    ),
    MitreRule(
        technique_id="T1595.003",
        name="Active Scanning: Wordlist Scanning",
        tactic="Reconnaissance",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1595/003/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        keywords=(
            "exposed endpoint",
            ".git/head",
            "swagger",
            "openapi.json",
            "directory listing",
            "server banner",
            "version leak",
            "metrics exposed",
            "attack surface",
        ),
        cwe_ids=("CWE-200", "CWE-538", "CWE-548"),
    ),
    MitreRule(
        technique_id="T1557",
        name="Adversary-in-the-Middle",
        tactic="Credential Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1557/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        keywords=(
            "weak tls",
            "tlsv1.0",
            "tlsv1.1",
            "sslv3",
            "expired certificate",
            "missing hsts",
            "strict-transport-security",
            "mitm",
            "cleartext http",
        ),
        cwe_ids=("CWE-319", "CWE-326", "CWE-295"),
    ),
    MitreRule(
        technique_id="T1110",
        name="Brute Force",
        tactic="Credential Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1110/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        keywords=(
            "brute force",
            "rate limit",
            "missing rate limiting",
            "ssh password",
            "passwordauthentication yes",
            "credential stuffing",
        ),
        cwe_ids=("CWE-307", "CWE-799"),
    ),
    MitreRule(
        technique_id="T1548",
        name="Abuse Elevation Control Mechanism",
        tactic="Privilege Escalation",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1548/",
        default_cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        keywords=(
            "sudoers",
            "nopasswd",
            "suid",
            "privilege escalation",
            "root login",
            "permitrootlogin yes",
            "world-writable",
        ),
        cwe_ids=("CWE-250", "CWE-269", "CWE-732"),
    ),
    MitreRule(
        technique_id="T1195.002",
        name="Supply Chain Compromise: Compromise Software Supply Chain",
        tactic="Initial Access",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1195/002/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
        keywords=(
            "supply chain",
            "dependency confusion",
            "typosquat",
            "unpinned dependency",
            "requirements.txt",
            "vulnerable dependency",
        ),
        cwe_ids=("CWE-1104", "CWE-829"),
    ),
    MitreRule(
        technique_id="T1083",
        name="File and Directory Discovery",
        tactic="Discovery",
        framework="ATT&CK",
        url="https://attack.mitre.org/techniques/T1083/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        keywords=(
            "path traversal",
            "directory traversal",
            "local file inclusion",
            "lfi",
            "../",
            "arbitrary file read",
        ),
        cwe_ids=("CWE-22", "CWE-23"),
    ),
    MitreRule(
        technique_id="AML.T0051",
        name="LLM Prompt Injection",
        tactic="Initial Access",
        framework="ATLAS",
        url="https://atlas.mitre.org/techniques/AML.T0051/",
        default_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
        keywords=(
            "prompt injection",
            "indirect prompt injection",
            "jailbreak",
            "system prompt leak",
            "llm injection",
            "ignore previous instructions",
        ),
        cwe_ids=("CWE-74",),
    ),
)

_SEVERITY_FALLBACK_VECTORS: Dict[str, str] = {
    "CRITICAL": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "HIGH": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "MEDIUM": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
    "LOW": "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
    "INFO": "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
}

_CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)


def _extract_cwe_tokens(text: str, cwe_field: str = "") -> List[str]:
    combined = f"{cwe_field or ''} {text or ''}"
    return sorted({m.group(0).upper() for m in _CWE_PATTERN.finditer(combined)})


def tag_mitre_attack(
    title: str = "",
    description: str = "",
    category: str = "",
    cwe: str = "",
) -> List[Dict[str, Any]]:
    """Deterministically tag a security finding with MITRE ATT&CK / ATLAS techniques."""
    haystack = " ".join(
        part.strip().lower() for part in (title, description, category, cwe) if part
    )
    extracted_cwes = set(_extract_cwe_tokens(haystack, cwe))

    matches: List[Dict[str, Any]] = []
    for rule in MITRE_ATTACK_CATALOG:
        matched_signals: List[str] = []

        for cwe_id in rule.cwe_ids:
            if cwe_id in extracted_cwes:
                matched_signals.append(cwe_id)

        for kw in rule.keywords:
            if kw in haystack:
                matched_signals.append(kw)

        if matched_signals:
            confidence = (
                "HIGH"
                if (len(matched_signals) >= 2 or any(s.startswith("CWE-") for s in matched_signals))
                else "MEDIUM"
            )
            matches.append(
                {
                    "technique_id": rule.technique_id,
                    "name": rule.name,
                    "tactic": rule.tactic,
                    "framework": rule.framework,
                    "url": rule.url,
                    "confidence": confidence,
                    "matched_signals": matched_signals,
                    "_default_cvss_vector": rule.default_cvss_vector,
                }
            )

    # Sort HIGH confidence first, then by number of matched signals descending
    matches.sort(
        key=lambda item: (
            0 if item["confidence"] == "HIGH" else 1,
            -len(item["matched_signals"]),
            item["technique_id"],
        )
    )
    return matches


def enrich_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Enrich a single finding with MITRE ATT&CK/ATLAS tags, CVSS v3.1, and priority."""
    title = str(finding.get("title") or "")
    description = str(finding.get("description") or finding.get("summary") or "")
    category = str(finding.get("category") or finding.get("agent_name") or "")
    severity = str(finding.get("severity") or "MEDIUM").upper()
    cwe = str(finding.get("cwe") or "")
    explicit_vector = finding.get("cvss_vector")

    raw_tags = tag_mitre_attack(
        title=title,
        description=description,
        category=category,
        cwe=cwe,
    )

    if explicit_vector:
        cvss_res = calculate_cvss_v31(str(explicit_vector), vector_source="explicit")
    elif raw_tags:
        inferred_vec = raw_tags[0]["_default_cvss_vector"]
        cvss_res = calculate_cvss_v31(inferred_vec, vector_source="inferred_from_mitre")
    else:
        fallback_vec = _SEVERITY_FALLBACK_VECTORS.get(
            severity, _SEVERITY_FALLBACK_VECTORS["MEDIUM"]
        )
        cvss_res = calculate_cvss_v31(fallback_vec, vector_source="inferred_from_severity")

    priority = calculate_exploitability_priority(
        cvss_res,
        internet_facing=bool(finding.get("internet_facing", False)),
        known_exploited=bool(finding.get("known_exploited", False)),
        poc_available=bool(finding.get("poc_available", False)),
    )

    public_tags = [
        {k: v for k, v in tag.items() if not k.startswith("_")}
        for tag in raw_tags
    ]

    enriched = dict(finding)
    enriched["mitre_attack"] = public_tags
    enriched["cvss"] = cvss_res.to_dict()
    enriched["exploitability_priority"] = priority
    return enriched


def enrich_findings_batch(findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Enrich a list of findings and sort descending by exploitability priority & CVSS."""
    enriched = [enrich_finding(item) for item in findings]
    enriched.sort(
        key=lambda f: (
            -f["exploitability_priority"]["score"],
            -f["cvss"]["base_score"],
            str(f.get("title") or ""),
        )
    )
    return enriched


def build_attack_matrix_summary(enriched_findings: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate enriched findings into a MITRE ATT&CK tactic/technique matrix summary."""
    tactics: Dict[str, Dict[str, Any]] = {}
    techniques: Dict[str, Dict[str, Any]] = {}
    severity_counts: Dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "NONE": 0,
    }
    priority_counts: Dict[str, int] = {
        "P0-IMMEDIATE": 0,
        "P1-URGENT": 0,
        "P2-HIGH": 0,
        "P3-MEDIUM": 0,
        "P4-LOW": 0,
    }

    cvss_scores: List[float] = []
    for item in enriched_findings:
        cvss_info = item.get("cvss") or {}
        sev = str(cvss_info.get("severity") or "NONE").upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        if "base_score" in cvss_info:
            cvss_scores.append(float(cvss_info["base_score"]))

        prio_tier = (item.get("exploitability_priority") or {}).get("tier")
        if prio_tier in priority_counts:
            priority_counts[prio_tier] += 1

        for tag in item.get("mitre_attack") or []:
            tactic = tag["tactic"]
            tid = tag["technique_id"]

            if tactic not in tactics:
                tactics[tactic] = {"tactic": tactic, "count": 0, "techniques": set()}
            tactics[tactic]["count"] += 1
            tactics[tactic]["techniques"].add(tid)

            if tid not in techniques:
                techniques[tid] = {
                    "technique_id": tid,
                    "name": tag["name"],
                    "tactic": tactic,
                    "framework": tag["framework"],
                    "url": tag["url"],
                    "count": 0,
                }
            techniques[tid]["count"] += 1

    tactic_list = sorted(
        (
            {
                "tactic": entry["tactic"],
                "count": entry["count"],
                "unique_techniques": len(entry["techniques"]),
                "technique_ids": sorted(entry["techniques"]),
            }
            for entry in tactics.values()
        ),
        key=lambda x: (-x["count"], x["tactic"]),
    )

    technique_list = sorted(
        techniques.values(),
        key=lambda x: (-x["count"], x["technique_id"]),
    )

    avg_cvss = round(sum(cvss_scores) / len(cvss_scores), 2) if cvss_scores else 0.0
    max_cvss = max(cvss_scores) if cvss_scores else 0.0

    return {
        "total_findings": len(enriched_findings),
        "average_cvss": avg_cvss,
        "max_cvss": max_cvss,
        "severity_distribution": severity_counts,
        "priority_distribution": priority_counts,
        "tactics": tactic_list,
        "techniques": technique_list,
    }

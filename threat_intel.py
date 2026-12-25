import os
import re
import json
import ipaddress
import logging
from pathlib import Path
from typing import Any, Dict, List, Tuple
import httpx

logger = logging.getLogger(__name__)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def _parse_requirements_txt(file_path: Path) -> List[Tuple[str, str, str]]:
    """Returns list of (ecosystem, package_name, version) tuples from requirements.txt."""
    deps: List[Tuple[str, str, str]] = []
    for raw_line in file_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)\s*([0-9][A-Za-z0-9._-]*)", line)
        if match:
            deps.append(("PyPI", match.group(1), match.group(2)))
    return deps


def _parse_package_json(file_path: Path) -> List[Tuple[str, str, str]]:
    """Returns list of (ecosystem, package_name, version) tuples from package.json."""
    deps: List[Tuple[str, str, str]] = []
    try:
        data = json.loads(file_path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return deps

    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg, raw_ver in block.items():
            ver = re.sub(r"^[\^~>=<\s]+", "", str(raw_ver or "")).strip()
            if ver and ver[0].isdigit():
                deps.append(("npm", pkg, ver))
    return deps


def check_dependency_cves() -> Dict[str, Any]:
    """
    Scans requirements.txt and package.json inside TARGET_AUDIT_DIR against the live
    OSV.dev vulnerability database (free, no API key required) to detect real CVEs.
    """
    base = Path(os.getenv("TARGET_AUDIT_DIR", "./sample_code")).resolve()
    deps: List[Tuple[str, str, str]] = []
    files_scanned: List[str] = []

    if base.exists():
        for req in sorted(base.rglob("requirements.txt"))[:5]:
            if "venv" in req.parts or ".git" in req.parts:
                continue
            files_scanned.append(str(req.relative_to(base)))
            deps.extend(_parse_requirements_txt(req))

        for pkg_json in sorted(base.rglob("package.json"))[:5]:
            if "node_modules" in pkg_json.parts or ".git" in pkg_json.parts:
                continue
            files_scanned.append(str(pkg_json.relative_to(base)))
            deps.extend(_parse_package_json(pkg_json))

    # Deduplicate (ecosystem, name, version)
    unique_deps = list(dict.fromkeys(deps))[:50]
    if not unique_deps:
        return {
            "files_scanned": files_scanned,
            "packages_checked": 0,
            "vulnerabilities": [],
            "note": "No pinned dependencies found in requirements.txt or package.json inside TARGET_AUDIT_DIR.",
        }

    queries = [
        {"package": {"name": name, "ecosystem": eco}, "version": ver}
        for eco, name, ver in unique_deps
    ]

    try:
        resp = httpx.post(OSV_BATCH_URL, json={"queries": queries}, timeout=15.0)
        if resp.status_code != 200:
            return {"error": f"OSV.dev API HTTP {resp.status_code}: {resp.text[:200]}"}
        results = resp.json().get("results", [])
    except Exception as exc:
        return {"error": f"OSV.dev query failed: {exc}"}

    findings: List[Dict[str, Any]] = []
    for (eco, name, ver), res in zip(unique_deps, results):
        vulns = res.get("vulns") or []
        for v in vulns[:5]:
            findings.append(
                {
                    "ecosystem": eco,
                    "package": name,
                    "installed_version": ver,
                    "vuln_id": v.get("id", "UNKNOWN"),
                    "aliases": v.get("aliases", [])[:3],
                    "summary": (v.get("summary") or "Vulnerability reported in OSV.dev")[:200],
                }
            )

    return {
        "files_scanned": files_scanned,
        "packages_checked": len(unique_deps),
        "vulnerable_count": len(findings),
        "vulnerabilities": findings[:30],
    }


def check_ip_reputation(ip_address: str) -> Dict[str, Any]:
    """
    Checks a public IP address reputation against AbuseIPDB (requires ABUSEIPDB_API_KEY in .env / Setup).
    Safely skips loopback and private IPs.
    """
    clean_ip = (ip_address or "").strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return {"error": f"Invalid IP address: '{clean_ip}'"}

    if ip_obj.is_loopback or ip_obj.is_private:
        return {
            "ip": str(ip_obj),
            "classification": "local_or_private",
            "abuse_confidence_score": 0,
            "note": "Private/loopback IP — skipped external reputation check.",
        }

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return {
            "ip": str(ip_obj),
            "note": "ABUSEIPDB_API_KEY is not configured. Add it in /setup for live IP reputation scoring.",
        }

    try:
        resp = httpx.get(
            ABUSEIPDB_URL,
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": str(ip_obj), "maxAgeInDays": "90"},
            timeout=12.0,
        )
        if resp.status_code != 200:
            return {"ip": str(ip_obj), "error": f"AbuseIPDB HTTP {resp.status_code}: {resp.text[:180]}"}
        data = resp.json().get("data", {})
        return {
            "ip": str(ip_obj),
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode", "N/A"),
            "isp": data.get("isp", "N/A"),
            "is_tor": data.get("isTor", False),
        }
    except Exception as exc:
        return {"ip": str(ip_obj), "error": f"AbuseIPDB request failed: {exc}"}

"""RT-17: Software Supply-Chain & SBOM Vulnerability Analyzer.

Zero-external-binary, Ubuntu VPS-compatible defensive supply-chain auditor:
- Parses Python (`requirements*.txt`, `pyproject.toml`) and Node.js
  (`package.json`, `package-lock.json`) dependency manifests safely offline.
- Evaluates dependencies against OWASP Software Supply-Chain risks:
  - SC-01: Unpinned / wildcard / floating version specifiers
  - SC-02: Direct Git / HTTP / unverified URL dependencies
  - SC-03: Typosquatting suspicion via Levenshtein edit distance
  - SC-04: Known vulnerable version advisory matching (built-in + custom rules)
  - SC-05: Missing lockfile / hash integrity hygiene
- Exports standards-compliant CycloneDX 1.5 JSON SBOMs with Package URLs (pURL).
- Persists deduplicated findings (SHA-256 fingerprints) and triage lifecycle
  in SQLite WAL mode using static parameterized queries.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

DB_NAME = os.getenv("AUDIT_DB_PATH", "audit_reports.db")

VALID_TRIAGE_STATUSES = frozenset({"open", "mitigated", "false_positive", "accepted_risk"})
VALID_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})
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
    ".tox",
})
MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MiB per manifest file
MAX_SCAN_FILES = 200

# High-value PyPI and npm packages commonly targeted by typosquatting campaigns.
TOP_PYPI_PACKAGES: tuple[str, ...] = (
    "requests",
    "urllib3",
    "fastapi",
    "pydantic",
    "cryptography",
    "numpy",
    "pandas",
    "django",
    "flask",
    "boto3",
    "pyyaml",
    "uvicorn",
    "starlette",
    "sqlalchemy",
    "jinja2",
    "pillow",
    "pytest",
    "httpx",
    "aiohttp",
    "celery",
    "redis",
    "paramiko",
    "scapy",
    "torch",
    "openai",
)

TOP_NPM_PACKAGES: tuple[str, ...] = (
    "express",
    "lodash",
    "axios",
    "react",
    "next",
    "typescript",
    "jsonwebtoken",
    "minimist",
    "chalk",
    "commander",
    "dotenv",
    "mongoose",
    "sequelize",
    "webpack",
    "eslint",
    "prettier",
    "socket.io",
    "cors",
    "helmet",
    "zod",
)

# Built-in offline advisory catalog (fixed_version is the first safe release).
BUILTIN_ADVISORIES: tuple[dict[str, str], ...] = (
    {
        "advisory_id": "CVE-2020-14343",
        "ecosystem": "pypi",
        "package": "pyyaml",
        "fixed_version": "5.4",
        "severity": "CRITICAL",
        "title": "PyYAML arbitrary code execution via FullLoader",
        "remediation": "Upgrade PyYAML to >= 5.4 (prefer 6.0.1+) and use yaml.safe_load().",
    },
    {
        "advisory_id": "CVE-2023-45803",
        "ecosystem": "pypi",
        "package": "urllib3",
        "fixed_version": "1.26.18",
        "severity": "MEDIUM",
        "title": "urllib3 request body not stripped after HTTP 303 redirect",
        "remediation": "Upgrade urllib3 to >= 1.26.18 (or >= 2.0.7).",
    },
    {
        "advisory_id": "CVE-2024-26130",
        "ecosystem": "pypi",
        "package": "cryptography",
        "fixed_version": "42.0.4",
        "severity": "HIGH",
        "title": "cryptography NULL pointer dereference in PKCS12 serialization",
        "remediation": "Upgrade cryptography to >= 42.0.4.",
    },
    {
        "advisory_id": "CVE-2024-24762",
        "ecosystem": "pypi",
        "package": "fastapi",
        "fixed_version": "0.109.1",
        "severity": "HIGH",
        "title": "FastAPI / python-multipart ReDoS in Content-Type header parsing",
        "remediation": "Upgrade fastapi to >= 0.109.1 and python-multipart to >= 0.0.7.",
    },
    {
        "advisory_id": "CVE-2024-47874",
        "ecosystem": "pypi",
        "package": "starlette",
        "fixed_version": "0.40.0",
        "severity": "HIGH",
        "title": "Starlette DoS via unbounded multipart form field memory allocation",
        "remediation": "Upgrade starlette to >= 0.40.0.",
    },
    {
        "advisory_id": "CVE-2024-34064",
        "ecosystem": "pypi",
        "package": "jinja2",
        "fixed_version": "3.1.4",
        "severity": "MEDIUM",
        "title": "Jinja2 XSS via xmlattr filter key injection",
        "remediation": "Upgrade jinja2 to >= 3.1.4.",
    },
    {
        "advisory_id": "CVE-2024-28219",
        "ecosystem": "pypi",
        "package": "pillow",
        "fixed_version": "10.3.0",
        "severity": "HIGH",
        "title": "Pillow buffer overflow in _imagingcms.c",
        "remediation": "Upgrade pillow to >= 10.3.0.",
    },
    {
        "advisory_id": "CVE-2024-35195",
        "ecosystem": "pypi",
        "package": "requests",
        "fixed_version": "2.32.0",
        "severity": "MEDIUM",
        "title": "Requests Session object ignores verify=False mismatch on subsequent requests",
        "remediation": "Upgrade requests to >= 2.32.0.",
    },
    {
        "advisory_id": "CVE-2021-23337",
        "ecosystem": "npm",
        "package": "lodash",
        "fixed_version": "4.17.21",
        "severity": "HIGH",
        "title": "Lodash command injection via template function",
        "remediation": "Upgrade lodash to >= 4.17.21.",
    },
    {
        "advisory_id": "CVE-2023-45857",
        "ecosystem": "npm",
        "package": "axios",
        "fixed_version": "1.6.0",
        "severity": "MEDIUM",
        "title": "Axios inadvertent XSRF-TOKEN header exposure to third-party hosts",
        "remediation": "Upgrade axios to >= 1.6.0.",
    },
    {
        "advisory_id": "CVE-2022-23529",
        "ecosystem": "npm",
        "package": "jsonwebtoken",
        "fixed_version": "9.0.0",
        "severity": "HIGH",
        "title": "jsonwebtoken insecure secretOrPublicKey handling leading to RCE",
        "remediation": "Upgrade jsonwebtoken to >= 9.0.0.",
    },
    {
        "advisory_id": "CVE-2021-44906",
        "ecosystem": "npm",
        "package": "minimist",
        "fixed_version": "1.2.6",
        "severity": "CRITICAL",
        "title": "Minimist prototype pollution vulnerability",
        "remediation": "Upgrade minimist to >= 1.2.6.",
    },
)

_REQ_NAME_SPEC_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*?)\s*$"
)
_EXACT_PIN_RE = re.compile(r"^==\s*([0-9]+(?:\.[0-9A-Za-z-]+)*)$")
_VERSION_EXTRACT_RE = re.compile(r"([0-9]+(?:\.[0-9]+){1,3})")
_GIT_SHA_RE = re.compile(r"@[0-9a-fA-F]{40}(?:$|[#?&])")


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _normalize_pkg_name(name: str, ecosystem: str) -> str:
    cleaned = name.strip().lower()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", cleaned)
    return cleaned


def _parse_version_tuple(version_str: str) -> tuple[int, ...] | None:
    match = _VERSION_EXTRACT_RE.search(version_str or "")
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:4])


def _is_version_below(current: str, fixed: str) -> bool:
    cur_t = _parse_version_tuple(current)
    fix_t = _parse_version_tuple(fixed)
    if cur_t is None or fix_t is None:
        return False
    return cur_t < fix_t


def _levenshtein_distance(a: str, b: str, max_dist: int = 2) -> int:
    """Compute bounded Levenshtein distance between two lowercase strings."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        row_min = i
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            curr[j] = val
            row_min = min(row_min, val)
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[-1]


def _make_fingerprint(rule_id: str, ecosystem: str, package: str, source_file: str) -> str:
    payload = f"{rule_id}|{ecosystem}|{_normalize_pkg_name(package, ecosystem)}|{source_file}".encode()
    return hashlib.sha256(payload).hexdigest()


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


def init_sbom_db(db_path: str | None = None) -> None:
    """Initialize SQLite tables for RT-17 SBOM & supply-chain scans."""
    with _db_conn(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sbom_scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                components_count INTEGER NOT NULL DEFAULT 0,
                findings_count INTEGER NOT NULL DEFAULT 0,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                low_count INTEGER NOT NULL DEFAULT 0,
                sbom_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sbom_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                rule_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL DEFAULT '',
                ecosystem TEXT NOT NULL,
                package_name TEXT NOT NULL,
                version_spec TEXT NOT NULL,
                source_file TEXT NOT NULL,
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


def parse_requirements_txt(content: str, source_file: str = "requirements.txt") -> list[dict[str, Any]]:
    """Parse pip requirements.txt content into structured dependency components."""
    if not isinstance(content, str):
        raise TypeError("requirements.txt content must be a string")

    components: list[dict[str, Any]] = []
    has_hashes = "--hash=" in content
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-r ", "--requirement", "-c ", "--constraint", "-f ", "--find-links", "--extra-index-url", "--index-url", "-e ")):
            continue
        # Strip inline --hash=... options while remembering hash presence.
        line_no_hash = re.sub(r"\s+--hash=\S+", "", line).strip()
        # Strip environment markers (`; python_version < ...`)
        line_core = line_no_hash.split(";", 1)[0].strip()
        if not line_core:
            continue

        # Direct URL or VCS reference (`pkg @ git+https://...` or `git+https://...`)
        if "://" in line_core or line_core.startswith("git+"):
            pkg_name = "unknown-url-dep"
            url_ref = line_core
            if " @ " in line_core:
                pkg_name, url_ref = [part.strip() for part in line_core.split(" @ ", 1)]
            elif "#egg=" in line_core:
                pkg_name = line_core.split("#egg=", 1)[1].split("&", 1)[0].strip()
            components.append(
                {
                    "ecosystem": "pypi",
                    "name": _normalize_pkg_name(pkg_name, "pypi"),
                    "version_spec": url_ref,
                    "pinned_version": None,
                    "is_pinned": False,
                    "is_direct_url": True,
                    "has_hash": "--hash=" in raw_line or has_hashes,
                    "source_file": source_file,
                    "line": line_no,
                }
            )
            continue

        match = _REQ_NAME_SPEC_RE.match(line_core)
        if not match:
            continue
        name, spec = match.group(1), match.group(2).strip()
        pin_match = _EXACT_PIN_RE.match(spec)
        pinned_version = pin_match.group(1) if pin_match else None
        components.append(
            {
                "ecosystem": "pypi",
                "name": _normalize_pkg_name(name, "pypi"),
                "version_spec": spec or "*",
                "pinned_version": pinned_version,
                "is_pinned": pinned_version is not None,
                "is_direct_url": False,
                "has_hash": "--hash=" in raw_line,
                "source_file": source_file,
                "line": line_no,
            }
        )
    return components


def parse_pyproject_toml(content: str, source_file: str = "pyproject.toml") -> list[dict[str, Any]]:
    """Parse PEP 621 dependencies from pyproject.toml."""
    if not isinstance(content, str):
        raise TypeError("pyproject.toml content must be a string")

    dep_strings: list[str] = []
    if tomllib is not None:
        try:
            data = tomllib.loads(content)
        except Exception as exc:
            raise ValueError(f"Invalid TOML in {source_file}: {exc}") from exc
        project = data.get("project") if isinstance(data, dict) else None
        if isinstance(project, dict):
            deps = project.get("dependencies")
            if isinstance(deps, list):
                dep_strings.extend(str(d) for d in deps if isinstance(d, str))
            opt = project.get("optional-dependencies")
            if isinstance(opt, dict):
                for group_deps in opt.values():
                    if isinstance(group_deps, list):
                        dep_strings.extend(str(d) for d in group_deps if isinstance(d, str))
    else:  # pragma: no cover - Python 3.10 fallback
        for match in re.finditer(r'"([A-Za-z0-9][A-Za-z0-9._\[\]-]*(?:\s*[=<>~!]+[^"]+)?)"', content):
            dep_strings.append(match.group(1))

    return parse_requirements_txt("\n".join(dep_strings), source_file=source_file)


def parse_package_json(content: str, source_file: str = "package.json") -> list[dict[str, Any]]:
    """Parse Node.js package.json dependencies."""
    if not isinstance(content, str):
        raise TypeError("package.json content must be a string")
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {source_file}: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"Expected JSON object in {source_file}")

    components: list[dict[str, Any]] = []
    sections = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
    for section in sections:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg_name, raw_spec in deps.items():
            if not isinstance(pkg_name, str) or not isinstance(raw_spec, str):
                continue
            spec = raw_spec.strip()
            is_url = any(
                spec.startswith(prefix)
                for prefix in ("http://", "https://", "git+", "git://", "github:")
            )
            exact_match = re.match(r"^v?([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)$", spec)
            pinned = exact_match.group(1) if exact_match else None
            components.append(
                {
                    "ecosystem": "npm",
                    "name": _normalize_pkg_name(pkg_name, "npm"),
                    "version_spec": spec or "*",
                    "pinned_version": pinned,
                    "is_pinned": pinned is not None,
                    "is_direct_url": is_url,
                    "has_hash": False,
                    "section": section,
                    "source_file": source_file,
                }
            )
    return components


def parse_package_lock_json(content: str, source_file: str = "package-lock.json") -> list[dict[str, Any]]:
    """Parse npm package-lock.json (v1/v2/v3) into pinned components."""
    if not isinstance(content, str):
        raise TypeError("package-lock.json content must be a string")
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {source_file}: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"Expected JSON object in {source_file}")

    components: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            version = str(meta.get("version") or "").strip()
            if not version:
                continue
            name = pkg_path.split("node_modules/")[-1].strip()
            if not name:
                continue
            key = (_normalize_pkg_name(name, "npm"), version)
            if key in seen:
                continue
            seen.add(key)
            components.append(
                {
                    "ecosystem": "npm",
                    "name": key[0],
                    "version_spec": version,
                    "pinned_version": version,
                    "is_pinned": True,
                    "is_direct_url": False,
                    "has_hash": bool(meta.get("integrity")),
                    "source_file": source_file,
                }
            )
    return components


def _detect_typosquat(name: str, ecosystem: str) -> str | None:
    """Return canonical popular package name if `name` looks like a typosquat."""
    norm = _normalize_pkg_name(name, ecosystem)
    if len(norm) < 4:
        return None
    catalog = TOP_PYPI_PACKAGES if ecosystem == "pypi" else TOP_NPM_PACKAGES
    if norm in catalog:
        return None
    max_d = 1 if len(norm) <= 5 else 2
    for target in catalog:
        if abs(len(norm) - len(target)) > max_d:
            continue
        dist = _levenshtein_distance(norm, target, max_dist=max_d)
        if 1 <= dist <= max_d:
            return target
    return None


def build_cyclonedx_sbom(
    target: str,
    components: Sequence[dict[str, Any]],
    findings: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Build a standards-compliant CycloneDX 1.5 JSON SBOM."""
    cdx_components: list[dict[str, Any]] = []
    bom_ref_map: dict[tuple[str, str], str] = {}

    for comp in components:
        eco = comp.get("ecosystem", "pypi")
        name = comp.get("name", "unknown")
        version = comp.get("pinned_version") or comp.get("version_spec") or "unknown"
        purl_type = "pypi" if eco == "pypi" else "npm"
        purl = f"pkg:{purl_type}/{name}@{version}"
        bom_ref = f"{purl_type}:{name}:{version}"
        key = (eco, name)
        if key not in bom_ref_map:
            bom_ref_map[key] = bom_ref
            cdx_components.append(
                {
                    "type": "library",
                    "bom-ref": bom_ref,
                    "name": name,
                    "version": version,
                    "purl": purl,
                    "properties": [
                        {"name": "source_file", "value": str(comp.get("source_file", ""))},
                        {"name": "pinned", "value": str(bool(comp.get("is_pinned"))).lower()},
                    ],
                }
            )

    cdx_vulns: list[dict[str, Any]] = []
    for finding in findings:
        if finding.get("rule_id") != "SC-04":
            continue
        eco = finding.get("ecosystem", "pypi")
        pkg = finding.get("package_name", "")
        ref = bom_ref_map.get((eco, pkg), f"{eco}:{pkg}")
        cdx_vulns.append(
            {
                "id": finding.get("advisory_id") or finding.get("rule_id"),
                "description": finding.get("title", ""),
                "ratings": [
                    {
                        "severity": str(finding.get("severity", "MEDIUM")).lower(),
                    }
                ],
                "recommendation": finding.get("remediation", ""),
                "affects": [{"ref": ref}],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _utc_now_iso(),
            "tools": [
                {
                    "vendor": "cyber-audit-agent",
                    "name": "RT-17 SBOM & Supply-Chain Analyzer",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "application",
                "name": target,
            },
        },
        "components": cdx_components,
        "vulnerabilities": cdx_vulns,
    }


def evaluate_components(
    components: Sequence[dict[str, Any]],
    *,
    custom_advisories: Sequence[dict[str, str]] | None = None,
    missing_lockfiles: Sequence[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Run SC-01 through SC-05 supply-chain checks over parsed components."""
    advisories: list[dict[str, str]] = list(BUILTIN_ADVISORIES)
    if custom_advisories:
        for adv in custom_advisories:
            if isinstance(adv, dict) and adv.get("package") and adv.get("fixed_version"):
                advisories.append(
                    {
                        "advisory_id": str(adv.get("advisory_id", "CUSTOM-ADV")),
                        "ecosystem": str(adv.get("ecosystem", "pypi")).lower(),
                        "package": _normalize_pkg_name(
                            str(adv["package"]), str(adv.get("ecosystem", "pypi")).lower()
                        ),
                        "fixed_version": str(adv["fixed_version"]),
                        "severity": str(adv.get("severity", "HIGH")).upper(),
                        "title": str(adv.get("title", "Custom vulnerable dependency advisory")),
                        "remediation": str(
                            adv.get(
                                "remediation",
                                f"Upgrade {adv['package']} to >= {adv['fixed_version']}.",
                            )
                        ),
                    }
                )

    findings: list[dict[str, Any]] = []

    for comp in components:
        eco = str(comp.get("ecosystem", "pypi")).lower()
        name = str(comp.get("name", "unknown"))
        spec = str(comp.get("version_spec", "*"))
        source_file = str(comp.get("source_file", "manifest"))
        is_direct_url = bool(comp.get("is_direct_url"))
        is_pinned = bool(comp.get("is_pinned"))

        # SC-02: Direct Git / HTTP / unverified URL dependency
        if is_direct_url:
            lower_spec = spec.lower()
            if lower_spec.startswith(("http://", "git+http://", "git://")):
                findings.append(
                    {
                        "rule_id": "SC-02",
                        "advisory_id": "",
                        "ecosystem": eco,
                        "package_name": name,
                        "version_spec": spec,
                        "source_file": source_file,
                        "severity": "CRITICAL",
                        "title": f"Cleartext unverified URL dependency for '{name}'",
                        "evidence": f"{source_file}: {name} references cleartext transport ({spec})",
                        "remediation": "Use HTTPS registry packages with exact pinned versions and SHA-256 hashes.",
                    }
                )
            elif not _GIT_SHA_RE.search(spec):
                findings.append(
                    {
                        "rule_id": "SC-02",
                        "advisory_id": "",
                        "ecosystem": eco,
                        "package_name": name,
                        "version_spec": spec,
                        "source_file": source_file,
                        "severity": "HIGH",
                        "title": f"Direct Git/URL dependency without immutable commit SHA for '{name}'",
                        "evidence": f"{source_file}: {spec} is not pinned to a 40-char commit hash",
                        "remediation": "Pin direct Git dependencies to a full 40-character commit SHA or publish to a trusted registry.",
                    }
                )
        # SC-01: Unpinned / wildcard / floating version
        elif not is_pinned:
            is_wildcard = spec in {"*", "latest", ""} or spec.endswith(".*") or spec.startswith(">")
            severity = "HIGH" if spec in {"*", "latest", ""} else "MEDIUM"
            findings.append(
                {
                    "rule_id": "SC-01",
                    "advisory_id": "",
                    "ecosystem": eco,
                    "package_name": name,
                    "version_spec": spec,
                    "source_file": source_file,
                    "severity": severity,
                    "title": f"Unpinned {'wildcard ' if is_wildcard else ''}dependency version for '{name}'",
                    "evidence": f"{source_file}: '{name}' uses floating specifier '{spec}'",
                    "remediation": f"Pin '{name}' to an exact audited version (e.g., ==X.Y.Z or exact semver in lockfile).",
                }
            )

        # SC-03: Typosquatting suspicion
        similar_pkg = _detect_typosquat(name, eco)
        if similar_pkg:
            findings.append(
                {
                    "rule_id": "SC-03",
                    "advisory_id": "",
                    "ecosystem": eco,
                    "package_name": name,
                    "version_spec": spec,
                    "source_file": source_file,
                    "severity": "HIGH",
                    "title": f"Potential typosquatting package '{name}' (resembles '{similar_pkg}')",
                    "evidence": f"{source_file}: '{name}' is within edit distance <=2 of popular {eco} package '{similar_pkg}'",
                    "remediation": f"Verify package publisher and intent; replace '{name}' with '{similar_pkg}' if unintended.",
                }
            )

        # SC-04: Known vulnerable version advisory matching
        version_candidate = comp.get("pinned_version") or spec
        for adv in advisories:
            if adv["ecosystem"] != eco or adv["package"] != name:
                continue
            if _is_version_below(str(version_candidate), adv["fixed_version"]):
                sev = adv["severity"] if adv["severity"] in VALID_SEVERITIES else "HIGH"
                findings.append(
                    {
                        "rule_id": "SC-04",
                        "advisory_id": adv["advisory_id"],
                        "ecosystem": eco,
                        "package_name": name,
                        "version_spec": spec,
                        "source_file": source_file,
                        "severity": sev,
                        "title": f"{adv['advisory_id']}: {adv['title']}",
                        "evidence": f"{source_file}: {name} ({spec}) < fixed version {adv['fixed_version']}",
                        "remediation": adv["remediation"],
                    }
                )

    # SC-05: Missing lockfile / integrity hygiene
    if missing_lockfiles:
        for item in missing_lockfiles:
            eco = item.get("ecosystem", "pypi")
            src = item.get("source_file", "manifest")
            findings.append(
                {
                    "rule_id": "SC-05",
                    "advisory_id": "",
                    "ecosystem": eco,
                    "package_name": "__project_lockfile__",
                    "version_spec": "missing",
                    "source_file": src,
                    "severity": "LOW",
                    "title": f"Missing lockfile or hash integrity verification for {src}",
                    "evidence": item.get("evidence", f"{src} has no companion lockfile or SHA-256 hashes"),
                    "remediation": item.get(
                        "remediation",
                        "Generate a lockfile (package-lock.json / uv.lock / pip-compile --generate-hashes) and commit it.",
                    ),
                }
            )

    return findings


def _persist_scan_results(
    target: str,
    ecosystem: str,
    components: Sequence[dict[str, Any]],
    findings: Sequence[dict[str, Any]],
    sbom: dict[str, Any],
    db_path: str | None = None,
) -> dict[str, Any]:
    init_sbom_db(db_path)
    now = _utc_now_iso()

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    persisted: list[dict[str, Any]] = []

    with _db_conn(db_path, row_factory=True) as conn:
        for f in findings:
            sev = f.get("severity", "MEDIUM").upper()
            if sev in counts:
                counts[sev] += 1
            fp = _make_fingerprint(
                f["rule_id"],
                f["ecosystem"],
                f["package_name"],
                f["source_file"],
            )
            existing = conn.execute(
                "SELECT id, occurrences, status FROM sbom_findings WHERE fingerprint = ?",
                (fp,),
            ).fetchone()
            if existing:
                new_occ = int(existing["occurrences"]) + 1
                conn.execute(
                    """
                    UPDATE sbom_findings
                    SET version_spec = ?, severity = ?, title = ?, evidence = ?,
                        remediation = ?, occurrences = ?, last_seen = ?
                    WHERE id = ?
                    """,
                    (
                        f["version_spec"],
                        sev,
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
                    INSERT INTO sbom_findings (
                        fingerprint, rule_id, advisory_id, ecosystem, package_name,
                        version_spec, source_file, severity, title, evidence,
                        remediation, status, triage_note, occurrences, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', '', 1, ?, ?)
                    """,
                    (
                        fp,
                        f["rule_id"],
                        f.get("advisory_id", ""),
                        f["ecosystem"],
                        f["package_name"],
                        f["version_spec"],
                        f["source_file"],
                        sev,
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
            INSERT INTO sbom_scan_runs (
                target, ecosystem, components_count, findings_count,
                critical_count, high_count, medium_count, low_count,
                sbom_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target,
                ecosystem,
                len(components),
                len(findings),
                counts["CRITICAL"],
                counts["HIGH"],
                counts["MEDIUM"],
                counts["LOW"],
                json.dumps(sbom),
                now,
            ),
        )
        run_id = int(run_cur.lastrowid)

    return {
        "run_id": run_id,
        "target": target,
        "ecosystem": ecosystem,
        "components_count": len(components),
        "findings_count": len(persisted),
        "severity_counts": counts,
        "components": list(components),
        "findings": persisted,
        "sbom": sbom,
        "created_at": now,
    }


def scan_manifest_content(
    filename: str,
    content: str,
    *,
    target: str = "inline-manifest",
    custom_advisories: Sequence[dict[str, str]] | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Parse and audit a single dependency manifest string and persist results."""
    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("filename is required")
    if not isinstance(content, str):
        raise TypeError("content must be a string")
    if len(content.encode("utf-8")) > MAX_MANIFEST_BYTES:
        raise ValueError("Manifest exceeds maximum allowed size (2 MiB)")

    lower_name = Path(filename).name.lower()
    if lower_name == "package.json":
        components = parse_package_json(content, source_file=filename)
        ecosystem = "npm"
    elif lower_name == "package-lock.json":
        components = parse_package_lock_json(content, source_file=filename)
        ecosystem = "npm"
    elif lower_name == "pyproject.toml":
        components = parse_pyproject_toml(content, source_file=filename)
        ecosystem = "pypi"
    elif lower_name.startswith("requirements") and lower_name.endswith(".txt"):
        components = parse_requirements_txt(content, source_file=filename)
        ecosystem = "pypi"
    else:
        raise ValueError(
            f"Unsupported manifest '{filename}'. Supported: requirements*.txt, pyproject.toml, package.json, package-lock.json"
        )

    findings = evaluate_components(components, custom_advisories=custom_advisories)
    sbom = build_cyclonedx_sbom(target, components, findings)
    return _persist_scan_results(target, ecosystem, components, findings, sbom, db_path=db_path)


def scan_project_directory(
    target_dir: str,
    *,
    allowed_root: str | None = None,
    custom_advisories: Sequence[dict[str, str]] | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Safely scan a project directory for Python & Node.js manifests and lockfile hygiene."""
    if not isinstance(target_dir, str) or not target_dir.strip():
        raise ValueError("target_dir is required")

    resolved_target = Path(target_dir).resolve()
    if allowed_root:
        resolved_root = Path(allowed_root).resolve()
        if not resolved_target.is_relative_to(resolved_root):
            raise ValueError("target_dir is outside the allowed audit root")
    if not resolved_target.exists() or not resolved_target.is_dir():
        raise ValueError(f"Directory does not exist: {target_dir}")

    components: list[dict[str, Any]] = []
    missing_lockfiles: list[dict[str, str]] = []
    ecosystems_found: set[str] = set()
    scanned_files = 0

    for root, dirs, files in os.walk(resolved_target):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        file_set = set(files)
        rel_dir = Path(root).relative_to(resolved_target)

        # Check lockfile hygiene per directory
        if "package.json" in file_set and not (
            {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"} & file_set
        ):
            missing_lockfiles.append(
                {
                    "ecosystem": "npm",
                    "source_file": str(rel_dir / "package.json") if str(rel_dir) != "." else "package.json",
                    "evidence": "package.json found without package-lock.json, yarn.lock, or pnpm-lock.yaml",
                    "remediation": "Run `npm install --package-lock-only` and commit package-lock.json.",
                }
            )

        for fname in sorted(files):
            if scanned_files >= MAX_SCAN_FILES:
                break
            lower = fname.lower()
            is_req = lower.startswith("requirements") and lower.endswith(".txt")
            if not (is_req or lower in {"pyproject.toml", "package.json", "package-lock.json"}):
                continue

            fpath = Path(root) / fname
            if fpath.is_symlink() or fpath.stat().st_size > MAX_MANIFEST_BYTES:
                continue

            rel_file = str(fpath.relative_to(resolved_target))
            text = fpath.read_text(encoding="utf-8", errors="replace")
            scanned_files += 1

            if is_req:
                parsed = parse_requirements_txt(text, source_file=rel_file)
                components.extend(parsed)
                ecosystems_found.add("pypi")
                if parsed and "--hash=" not in text and not ({"poetry.lock", "uv.lock", "Pipfile.lock"} & file_set):
                    missing_lockfiles.append(
                        {
                            "ecosystem": "pypi",
                            "source_file": rel_file,
                            "evidence": f"{rel_file} lacks --hash= integrity digests and no Python lockfile exists alongside it",
                            "remediation": "Generate hash-pinned requirements using `pip-compile --generate-hashes` or `uv lock`.",
                        }
                    )
            elif lower == "pyproject.toml":
                components.extend(parse_pyproject_toml(text, source_file=rel_file))
                ecosystems_found.add("pypi")
            elif lower == "package.json":
                components.extend(parse_package_json(text, source_file=rel_file))
                ecosystems_found.add("npm")
            elif lower == "package-lock.json":
                components.extend(parse_package_lock_json(text, source_file=rel_file))
                ecosystems_found.add("npm")

    ecosystem_label = ",".join(sorted(ecosystems_found)) if ecosystems_found else "none"
    findings = evaluate_components(
        components,
        custom_advisories=custom_advisories,
        missing_lockfiles=missing_lockfiles,
    )
    sbom = build_cyclonedx_sbom(resolved_target.name, components, findings)
    return _persist_scan_results(
        str(resolved_target),
        ecosystem_label,
        components,
        findings,
        sbom,
        db_path=db_path,
    )


def list_sbom_findings(
    *,
    status: str | None = None,
    severity: str | None = None,
    ecosystem: str | None = None,
    limit: int = 100,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """List persisted SBOM supply-chain findings with optional filters."""
    init_sbom_db(db_path)
    safe_limit = max(1, min(int(limit), 500))
    status_val = status.lower() if status else None
    sev_val = severity.upper() if severity else None
    eco_val = ecosystem.lower() if ecosystem else None

    with _db_conn(db_path, row_factory=True) as conn:
        rows = conn.execute(
            """
            SELECT id, fingerprint, rule_id, advisory_id, ecosystem, package_name,
                   version_spec, source_file, severity, title, evidence,
                   remediation, status, triage_note, occurrences, first_seen, last_seen
            FROM sbom_findings
            WHERE (? IS NULL OR status = ?)
              AND (? IS NULL OR severity = ?)
              AND (? IS NULL OR ecosystem = ?)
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
            (status_val, status_val, sev_val, sev_val, eco_val, eco_val, safe_limit),
        ).fetchall()
    return [dict(r) for r in rows]


def update_sbom_finding_status(
    finding_id: int,
    new_status: str,
    triage_note: str = "",
    db_path: str | None = None,
) -> dict[str, Any]:
    """Update triage status of a persisted SBOM finding."""
    if new_status not in VALID_TRIAGE_STATUSES:
        raise ValueError(
            f"Invalid status '{new_status}'. Allowed: {', '.join(sorted(VALID_TRIAGE_STATUSES))}"
        )
    init_sbom_db(db_path)
    now = _utc_now_iso()
    with _db_conn(db_path, row_factory=True) as conn:
        cur = conn.execute(
            """
            UPDATE sbom_findings
            SET status = ?, triage_note = ?, last_seen = ?
            WHERE id = ?
            """,
            (new_status, triage_note.strip()[:500], now, int(finding_id)),
        )
        if cur.rowcount == 0:
            raise ValueError(f"SBOM finding {finding_id} not found")
        row = conn.execute(
            "SELECT * FROM sbom_findings WHERE id = ?",
            (int(finding_id),),
        ).fetchone()
    return dict(row)


def get_latest_sbom(db_path: str | None = None) -> dict[str, Any] | None:
    """Return the most recently generated CycloneDX 1.5 SBOM."""
    init_sbom_db(db_path)
    with _db_conn(db_path, row_factory=True) as conn:
        row = conn.execute(
            "SELECT id, target, ecosystem, sbom_json, created_at FROM sbom_scan_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if not row:
        return None
    return {
        "run_id": int(row["id"]),
        "target": str(row["target"]),
        "ecosystem": str(row["ecosystem"]),
        "created_at": str(row["created_at"]),
        "sbom": json.loads(str(row["sbom_json"])),
    }


def get_sbom_summary(db_path: str | None = None) -> dict[str, Any]:
    """Aggregate supply-chain scan telemetry, open risk counts, and ecosystem breakdown."""
    init_sbom_db(db_path)
    with _db_conn(db_path, row_factory=True) as conn:
        total_runs = int(conn.execute("SELECT COUNT(*) FROM sbom_scan_runs").fetchone()[0])
        total_findings = int(conn.execute("SELECT COUNT(*) FROM sbom_findings").fetchone()[0])
        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM sbom_findings GROUP BY status"
        ).fetchall()
        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM sbom_findings WHERE status = 'open' GROUP BY severity"
        ).fetchall()
        eco_rows = conn.execute(
            "SELECT ecosystem, COUNT(*) AS cnt FROM sbom_findings GROUP BY ecosystem"
        ).fetchall()
        latest_run = conn.execute(
            "SELECT id, target, components_count, findings_count, created_at FROM sbom_scan_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()

    by_status = {str(r["status"]): int(r["cnt"]) for r in status_rows}
    open_by_severity = {str(r["severity"]): int(r["cnt"]) for r in sev_rows}
    by_ecosystem = {str(r["ecosystem"]): int(r["cnt"]) for r in eco_rows}

    return {
        "total_runs": total_runs,
        "total_findings": total_findings,
        "by_status": by_status,
        "open_by_severity": open_by_severity,
        "by_ecosystem": by_ecosystem,
        "latest_run": dict(latest_run) if latest_run else None,
    }

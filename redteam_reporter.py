"""Executive Red Team Report Generator (RT-6).

Generates CISO-ready Authorized Red Team & Security Audit reports in:
- Structured JSON (with SHA-256 integrity digest)
- Markdown (.md)
- Self-contained, print-ready, XSS-escaped HTML (.html)

Zero external dependencies (Python standard library only). Gracefully enriches
findings with RT-3 (mitre_cvss_engine) and RT-4 (validation_chaining_agent)
when those modules are present on the host.
"""

from __future__ import annotations

import hashlib
import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

_SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 7,
    "LOW": 2,
    "INFO": 0,
}

_SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def _normalize_severity(raw: Any) -> str:
    val = str(raw or "INFO").strip().upper()
    return val if val in _SEVERITY_ORDER else "INFO"


def _compute_risk_posture(severity_counts: Dict[str, int]) -> Dict[str, Any]:
    raw_score = sum(
        severity_counts.get(sev, 0) * weight for sev, weight in _SEVERITY_WEIGHTS.items()
    )
    score = min(100, raw_score)
    if score >= 75 or severity_counts.get("CRITICAL", 0) > 0:
        rating = "CRITICAL"
    elif score >= 45 or severity_counts.get("HIGH", 0) >= 2:
        rating = "HIGH"
    elif score >= 15:
        rating = "MODERATE"
    else:
        rating = "LOW"
    return {"risk_score": score, "risk_rating": rating}


def _build_remediation_roadmap(open_issues: Sequence[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    immediate: List[Dict[str, Any]] = []
    short_term: List[Dict[str, Any]] = []
    strategic: List[Dict[str, Any]] = []

    for item in open_issues:
        sev = _normalize_severity(item.get("severity"))
        entry = {
            "title": str(item.get("title") or "Untitled Finding"),
            "severity": sev,
            "file_path": str(item.get("file_path") or ""),
            "remediation": str(
                item.get("remediation")
                or item.get("recommendation")
                or "Review finding details, apply defense-in-depth patch, and verify via regression test."
            ),
        }
        if sev in {"CRITICAL", "HIGH"}:
            immediate.append(entry)
        elif sev == "MEDIUM":
            short_term.append(entry)
        else:
            strategic.append(entry)

    return {
        "immediate_24h": immediate[:15],
        "short_term_7d": short_term[:15],
        "strategic_30d": strategic[:15],
    }


def build_redteam_report_data(
    *,
    engagement_name: str = "Authorized Red Team & Security Assessment",
    target_scope: str = "Configured Production / Staging Scope",
    assessor: str = "admin",
    executive_notes: str = "",
    issues: Sequence[Dict[str, Any]] = (),
    pending_actions: Sequence[Dict[str, Any]] = (),
) -> Dict[str, Any]:
    """Assemble structured executive report data with integrity digest."""
    normalized_issues: List[Dict[str, Any]] = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    status_counts = {"open": 0, "resolved": 0, "false_positive": 0}

    for raw in issues:
        item = dict(raw)
        sev = _normalize_severity(item.get("severity"))
        st = str(item.get("status") or "open").strip().lower()
        item["severity"] = sev
        item["status"] = st
        normalized_issues.append(item)

        if st in status_counts:
            status_counts[st] += 1
        if st == "open":
            severity_counts[sev] += 1

    # Optional enrichment if RT-3 / RT-4 modules exist
    mitre_summary: Optional[Dict[str, Any]] = None
    attack_paths: Optional[Dict[str, Any]] = None
    try:
        import mitre_cvss_engine  # type: ignore

        enriched = mitre_cvss_engine.enrich_findings_batch(normalized_issues)
        mitre_summary = mitre_cvss_engine.build_attack_matrix_summary(enriched)
        normalized_issues = enriched
    except Exception:
        pass

    try:
        from agents import validation_chaining_agent as vca  # type: ignore

        attack_paths = vca.build_attack_paths(normalized_issues)
    except Exception:
        pass

    open_issues = [i for i in normalized_issues if i.get("status") == "open"]
    open_issues.sort(
        key=lambda x: (
            _SEVERITY_ORDER.get(x.get("severity", "INFO"), 4),
            -int(x.get("occurrences") or 1),
            str(x.get("title") or ""),
        )
    )

    posture = _compute_risk_posture(severity_counts)
    roadmap = _build_remediation_roadmap(open_issues)

    generated_at = datetime.now(timezone.utc).isoformat()
    report: Dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": generated_at,
        "engagement": {
            "name": engagement_name.strip() or "Authorized Red Team Assessment",
            "target_scope": target_scope.strip() or "Default Configured Scope",
            "assessor": assessor,
            "executive_notes": executive_notes.strip(),
        },
        "executive_summary": {
            "risk_score": posture["risk_score"],
            "risk_rating": posture["risk_rating"],
            "total_issues": len(normalized_issues),
            "open_issues": status_counts["open"],
            "resolved_issues": status_counts["resolved"],
            "false_positives": status_counts["false_positive"],
            "pending_hitl_actions": sum(
                1 for a in pending_actions if str(a.get("status") or "").lower() == "pending"
            ),
            "open_severity_counts": severity_counts,
        },
        "top_open_findings": open_issues[:30],
        "remediation_roadmap": roadmap,
        "mitre_summary": mitre_summary,
        "attack_paths": attack_paths,
    }

    canonical_bytes = json.dumps(report, sort_keys=True, ensure_ascii=False).encode("utf-8")
    report["integrity"] = {
        "algorithm": "SHA-256",
        "report_sha256": hashlib.sha256(canonical_bytes).hexdigest(),
    }
    return report


def render_redteam_markdown(report: Dict[str, Any]) -> str:
    """Render structured report data as a CISO-ready Markdown document."""
    eng = report["engagement"]
    summary = report["executive_summary"]
    sev = summary["open_severity_counts"]
    roadmap = report["remediation_roadmap"]

    lines: List[str] = [
        f"# {eng['name']}",
        "",
        f"- **Generated (UTC):** `{report['generated_at']}`",
        f"- **Target Scope:** {eng['target_scope']}",
        f"- **Assessor:** `{eng['assessor']}`",
        f"- **Overall Risk Posture:** **{summary['risk_rating']}** ({summary['risk_score']}/100)",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total Tracked Findings | {summary['total_issues']} |",
        f"| Open Findings | {summary['open_issues']} |",
        f"| Critical (Open) | {sev['CRITICAL']} |",
        f"| High (Open) | {sev['HIGH']} |",
        f"| Medium (Open) | {sev['MEDIUM']} |",
        f"| Low (Open) | {sev['LOW']} |",
        f"| Resolved | {summary['resolved_issues']} |",
        f"| Pending HITL Actions | {summary['pending_hitl_actions']} |",
        "",
    ]

    if eng.get("executive_notes"):
        lines.extend(["### Assessor Notes", "", eng["executive_notes"], ""])

    lines.extend(["## Top Open Findings", ""])
    top_findings = report.get("top_open_findings") or []
    if not top_findings:
        lines.append("_No open findings recorded for this engagement._")
    else:
        lines.extend(
            [
                "| # | Severity | Title | Location | Occurrences |",
                "| ---: | --- | --- | --- | ---: |",
            ]
        )
        for idx, item in enumerate(top_findings, start=1):
            title = str(item.get("title") or "Untitled").replace("|", "\\|")
            loc = str(item.get("file_path") or item.get("category") or "N/A").replace("|", "\\|")
            occ = int(item.get("occurrences") or 1)
            lines.append(f"| {idx} | **{item['severity']}** | {title} | `{loc}` | {occ} |")

    lines.extend(["", "## Prioritized Remediation Roadmap", ""])
    for heading, key in (
        ("### Immediate (0–24 Hours — Critical/High)", "immediate_24h"),
        ("### Short-Term (7 Days — Medium)", "short_term_7d"),
        ("### Strategic Hardening (30 Days — Low/Info)", "strategic_30d"),
    ):
        lines.append(heading)
        entries = roadmap.get(key) or []
        if not entries:
            lines.append("- None.")
        else:
            for e in entries:
                lines.append(f"- **[{e['severity']}] {e['title']}**: {e['remediation']}")
        lines.append("")

    digest = (report.get("integrity") or {}).get("report_sha256", "")
    lines.extend(
        [
            "## Report Integrity",
            f"- **SHA-256:** `{digest}`",
            "",
        ]
    )
    return "\n".join(lines)


def render_redteam_html(report: Dict[str, Any]) -> str:
    """Render structured report data as a self-contained, XSS-safe, print-ready HTML report."""
    e = html.escape
    eng = report["engagement"]
    summary = report["executive_summary"]
    sev = summary["open_severity_counts"]
    roadmap = report["remediation_roadmap"]
    digest = (report.get("integrity") or {}).get("report_sha256", "")

    finding_rows = []
    for idx, item in enumerate(report.get("top_open_findings") or [], start=1):
        sev_label = e(str(item.get("severity") or "INFO"))
        title = e(str(item.get("title") or "Untitled"))
        loc = e(str(item.get("file_path") or item.get("category") or "N/A"))
        occ = int(item.get("occurrences") or 1)
        finding_rows.append(
            f"<tr><td>{idx}</td><td><span class='badge badge-{sev_label.lower()}'>{sev_label}</span></td>"
            f"<td>{title}</td><td><code>{loc}</code></td><td>{occ}</td></tr>"
        )
    findings_html = (
        "\n".join(finding_rows)
        if finding_rows
        else "<tr><td colspan='5'>No open findings recorded for this engagement.</td></tr>"
    )

    def _roadmap_list(items: Sequence[Dict[str, Any]]) -> str:
        if not items:
            return "<p class='muted'>None.</p>"
        lis = "".join(
            f"<li><strong>[{e(x['severity'])}] {e(x['title'])}</strong>: {e(x['remediation'])}</li>"
            for x in items
        )
        return f"<ul>{lis}</ul>"

    notes_block = (
        f"<section class='card'><h2>Assessor Notes</h2><p>{e(eng['executive_notes'])}</p></section>"
        if eng.get("executive_notes")
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{e(eng['name'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 24px; background: #0b1120; color: #e2e8f0; line-height: 1.5; }}
  .container {{ max-width: 1024px; margin: 0 auto; }}
  header {{ border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0 0 8px 0; font-size: 1.75rem; color: #f8fafc; }}
  h2 {{ font-size: 1.15rem; color: #38bdf8; margin-top: 0; }}
  .meta {{ font-size: 0.9rem; color: #94a3b8; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 14px; }}
  .kpi .label {{ font-size: 0.78rem; color: #94a3b8; text-transform: uppercase; }}
  .kpi .val {{ font-size: 1.5rem; font-weight: 700; color: #f8fafc; }}
  .card {{ background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 18px; margin-bottom: 18px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #1f2937; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #9a3412; color: #fed7aa; }}
  .badge-medium {{ background: #78350f; color: #fde68a; }}
  .badge-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge-info {{ background: #334155; color: #e2e8f0; }}
  .muted {{ color: #94a3b8; }}
  footer {{ margin-top: 24px; font-size: 0.8rem; color: #64748b; border-top: 1px solid #1e293b; padding-top: 12px; }}
  @media print {{ body {{ background: #ffffff; color: #0f172a; }} .card, .kpi {{ background: #ffffff; border-color: #cbd5e1; }} h1, .kpi .val {{ color: #0f172a; }} }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{e(eng['name'])}</h1>
    <div class="meta">
      Scope: <strong>{e(eng['target_scope'])}</strong> &middot;
      Assessor: <code>{e(eng['assessor'])}</code> &middot;
      Generated: <code>{e(report['generated_at'])}</code>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="label">Risk Posture</div><div class="val">{e(summary['risk_rating'])} ({summary['risk_score']})</div></div>
    <div class="kpi"><div class="label">Open Findings</div><div class="val">{summary['open_issues']}</div></div>
    <div class="kpi"><div class="label">Critical</div><div class="val">{sev['CRITICAL']}</div></div>
    <div class="kpi"><div class="label">High</div><div class="val">{sev['HIGH']}</div></div>
    <div class="kpi"><div class="label">Medium</div><div class="val">{sev['MEDIUM']}</div></div>
    <div class="kpi"><div class="label">Resolved</div><div class="val">{summary['resolved_issues']}</div></div>
  </section>

  {notes_block}

  <section class="card">
    <h2>Top Open Findings</h2>
    <table>
      <thead><tr><th>#</th><th>Severity</th><th>Title</th><th>Location</th><th>Hits</th></tr></thead>
      <tbody>{findings_html}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Prioritized Remediation Roadmap</h2>
    <h3>Immediate (0&ndash;24 Hours)</h3>
    {_roadmap_list(roadmap['immediate_24h'])}
    <h3>Short-Term (7 Days)</h3>
    {_roadmap_list(roadmap['short_term_7d'])}
    <h3>Strategic Hardening (30 Days)</h3>
    {_roadmap_list(roadmap['strategic_30d'])}
  </section>

  <footer>
    Report Integrity (SHA-256): <code>{e(digest)}</code>
  </footer>
</div>
</body>
</html>
"""

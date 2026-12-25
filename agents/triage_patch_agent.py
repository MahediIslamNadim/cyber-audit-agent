import os
import re
import json
import logging
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from database import (
    get_bug_issue_by_id,
    save_bug_issue_patch,
    upsert_bug_issue,
)
from event_bus import event_bus
from llm_router import LLMRouter
from agents.base import AgentResult

logger = logging.getLogger(__name__)

TRIAGE_SYSTEM_PROMPT = """You are FindingTriageAgent, a precision vulnerability deduplication extractor.
Given a security audit report, extract each distinct security finding into a structured JSON array.

Rules:
- Only include real vulnerabilities, misconfigurations, or active threats (ignore clean/no-issue notes).
- Use stable, normalized titles so the same bug gets the exact same title across future cycles (for fingerprint deduplication).
- Return ONLY a valid JSON array (no markdown fences, no commentary). Return `[]` if there are no actionable findings.

Each item MUST have these keys:
{
  "title": "Short stable vulnerability title (e.g., SQL Injection in get_user)",
  "category": "OWASP-Injection | Secrets | Auth | Misconfiguration | XSS | PathTraversal | ServerSecurity",
  "severity": "HIGH | MEDIUM | LOW",
  "file_path": "Relative file path inside target dir if code issue, or 'vps-server' for server/log issues",
  "line_number": 0,
  "description": "Concise technical summary of the issue",
  "remediation": "Concise defensive fix"
}
"""

PATCH_SYSTEM_PROMPT = """You are AutoPatchAgent, a senior defensive security engineer.
Generate a minimal, production-safe Unified Git Diff patch that fixes the reported security issue without breaking existing functionality.

Rules:
- Output ONLY a clean unified diff starting with `--- a/<file>` and `+++ b/<file>` followed by `@@ ... @@` hunks.
- If the issue is a server/config finding without a local source file, output a unified diff for the relevant config file (e.g., `--- a/nginx.conf` / `+++ b/nginx.conf`) or a concise hardening diff block.
- Do NOT include exploit payloads or unrelated code refactors.
"""


def _parse_json_array(raw_text: str) -> List[Dict[str, Any]]:
    cleaned = (raw_text or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("[")
    end = cleaned.rfind("]")
    if start == -1 or end == -1 or end <= start:
        return []
    try:
        data = json.loads(cleaned[start : end + 1])
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def _clean_diff_output(raw_text: str) -> str:
    text = (raw_text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:diff|patch)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _safe_read_source(file_path: str) -> str:
    if not file_path or file_path in ("vps-server", "general"):
        return ""
    base = Path(os.getenv("TARGET_AUDIT_DIR", "./sample_code")).resolve()
    candidate = (base / file_path).resolve()
    if not str(candidate).startswith(str(base)):
        return ""
    if not candidate.exists() or not candidate.is_file():
        return ""
    try:
        return candidate.read_text(encoding="utf-8", errors="ignore")[:10000]
    except Exception:
        return ""


class FindingTriageAgent:
    """Extracts structured findings and deduplicates them via SHA-256 fingerprint hashes."""

    name = "FindingTriageAgent"

    def triage_report(
        self,
        router: LLMRouter,
        cycle_num: int,
        report_result: AgentResult,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        if on_activity:
            on_activity(f"Cycle #{cycle_num}: FindingTriageAgent deduplicating findings...")

        if report_result.severity == "INFO":
            return {
                "new": 0,
                "duplicate": 0,
                "suppressed_fp": 0,
                "regression": 0,
                "actionable_ids": [],
                "high_new_ids": [],
            }

        prompt = (
            f"Extract up to 8 distinct security findings from Cycle #{cycle_num} "
            f"(Overall Severity: {report_result.severity}) as a JSON array:\n\n"
            f"{report_result.summary}"
        )

        raw_reply, _ = router.generate_text(
            agent_name=self.name,
            system_instruction=TRIAGE_SYSTEM_PROMPT,
            prompt=prompt,
            temperature=0.1,
        )

        items = _parse_json_array(raw_reply)
        stats: Dict[str, Any] = {
            "new": 0,
            "duplicate": 0,
            "suppressed_fp": 0,
            "regression": 0,
            "actionable_ids": [],
            "high_new_ids": [],
        }

        for item in items[:8]:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title", "")).strip()
            desc = str(item.get("description", "")).strip()
            rem = str(item.get("remediation", "")).strip()
            if not title or not desc:
                continue

            sev = str(item.get("severity", "MEDIUM")).upper()
            if sev not in ("HIGH", "MEDIUM", "LOW"):
                sev = "MEDIUM"

            try:
                line_num = int(item.get("line_number") or 0)
            except (TypeError, ValueError):
                line_num = 0

            res = upsert_bug_issue(
                title=title,
                category=str(item.get("category", "General")),
                severity=sev,
                description=desc,
                remediation=rem or "Apply defensive validation and least-privilege controls.",
                file_path=str(item.get("file_path", "")),
                line_number=line_num,
                cycle_num=cycle_num,
            )

            outcome = res["outcome"]
            stats[outcome] = stats.get(outcome, 0) + 1

            if outcome in ("new", "regression"):
                stats["actionable_ids"].append(res["id"])
                if sev == "HIGH":
                    stats["high_new_ids"].append(res["id"])

            if outcome == "regression":
                event_bus.emit(
                    event_type="finding_regression",
                    source=self.name,
                    message=f"REGRESSION detected for Issue #{res['id']}: {title} (reopened)",
                    level="error",
                )
            elif outcome == "suppressed_fp":
                event_bus.emit(
                    event_type="finding_suppressed",
                    source=self.name,
                    message=f"Suppressed known False Positive #{res['id']}: {title}",
                    level="info",
                )

        logger.info(
            f"[FindingTriageAgent] Cycle #{cycle_num}: "
            f"new={stats['new']}, dup={stats['duplicate']}, "
            f"fp_suppressed={stats['suppressed_fp']}, regression={stats['regression']}"
        )
        return stats


class AutoPatchAgent:
    """Generates minimal Unified Git Diff patches for deduplicated bug issues."""

    name = "AutoPatchAgent"

    def generate_patch_for_issue(
        self,
        router: LLMRouter,
        issue_id: int,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        issue = get_bug_issue_by_id(issue_id)
        if not issue:
            return {"ok": False, "error": f"Issue #{issue_id} not found."}

        if on_activity:
            on_activity(f"AutoPatchAgent generating unified diff for Issue #{issue_id}...")

        file_path = issue.get("file_path") or ""
        source_code = _safe_read_source(file_path)

        code_block = (
            f"\nActual source file `{file_path}`:\n```\n{source_code}\n```\n"
            if source_code
            else "\n(Local source file not readable; provide a best-practice unified diff for the affected file/config.)\n"
        )

        prompt = (
            f"Generate a safe Unified Git Diff patch for Issue #{issue_id}:\n"
            f"- Title: {issue['title']}\n"
            f"- Category: {issue['category']}\n"
            f"- Severity: {issue['severity']}\n"
            f"- File: {file_path or 'unknown'} (Line: {issue.get('line_number', 0)})\n"
            f"- Description: {issue['description']}\n"
            f"- Remediation Goal: {issue['remediation']}\n"
            f"{code_block}"
        )

        raw_diff, provider = router.generate_text(
            agent_name=self.name,
            system_instruction=PATCH_SYSTEM_PROMPT,
            prompt=prompt,
            temperature=0.1,
        )

        clean_diff = _clean_diff_output(raw_diff)
        save_bug_issue_patch(issue_id, clean_diff)

        event_bus.emit(
            event_type="patch_generated",
            source=self.name,
            message=f"Generated Auto-Patch Diff for Issue #{issue_id} ({issue['title']}) via `{provider}`.",
            level="success",
            meta={"issue_id": issue_id},
        )
        return {
            "ok": True,
            "issue_id": issue_id,
            "provider": provider,
            "patch_diff": clean_diff,
        }

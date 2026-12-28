import json
import logging
import re
from typing import Any, Callable, Dict, List, Optional

from agents.base import AgentResult, BaseAgent
from database import (
    get_episodic_memories,
    get_false_positive_summaries,
    get_resolved_patched_issues,
    normalize_project_key,
    upsert_episodic_memory,
    upsert_pattern,
)
from llm_router import LLMRouter

logger = logging.getLogger(__name__)

PATTERN_LEARNER_SYSTEM_PROMPT = """You are PatternLearnerAgent, the defensive knowledge-base builder for a Cybersecurity Audit Platform.
Given a security audit report, extract reusable, generalized defensive bug patterns so future audits can detect the same class of vulnerability faster.

Rules:
- Only extract genuine, actionable defensive bug/misconfiguration patterns (ignore clean/no-issue reports).
- Never include exploit payloads; focus strictly on static detection signatures and safe defensive remediations.
- Return ONLY a valid JSON array (no markdown fences, no commentary). Return `[]` if no real bug pattern was found.

Each item in the JSON array MUST have these exact keys:
{
  "pattern_name": "Short generalized name (e.g., Unparameterized SQL Query)",
  "category": "OWASP-Injection | Secrets | Auth | Misconfiguration | XSS | PathTraversal | ServerSecurity",
  "severity": "HIGH | MEDIUM | LOW",
  "language": "python | javascript | php | nginx | linux | any",
  "regex_signature": "Optional safe Python regex to detect this code anti-pattern, or empty string if not regex-detectable",
  "description": "Concise explanation of the vulnerable pattern to look for in future audits",
  "remediation": "Concise defensive fix recommendation"
}
"""


def _summarize_patch_diff(patch_diff: str) -> str:
    """Extracts a compact 1-2 line defensive summary of added lines from a unified diff."""
    added_lines = [
        line[1:].strip()
        for line in (patch_diff or "").splitlines()
        if line.startswith("+") and not line.startswith("+++") and line[1:].strip()
    ]
    if not added_lines:
        return ""
    return "; ".join(added_lines[:3])[:260]


class PatternLearnerAgent(BaseAgent):
    """Learns reusable bug patterns and maintains context-aware project episodic memory."""

    def __init__(self):
        super().__init__(
            name="PatternLearnerAgent",
            system_instruction=PATTERN_LEARNER_SYSTEM_PROMPT,
            tools=[],
            max_tool_steps=1,
            temperature=0.1,
        )

    @staticmethod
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

    @staticmethod
    def _validate_regex(pattern: str) -> str:
        sig = (pattern or "").strip()
        if not sig or len(sig) > 250:
            return ""
        try:
            re.compile(sig)
            return sig
        except re.error:
            return ""

    def sync_episodic_memory(
        self,
        project_key: Optional[str] = None,
        cycle_num: int = 0,
    ) -> Dict[str, int]:
        """Distills historical false positives and resolved/approved patches into project episodic memory."""
        proj = normalize_project_key(project_key)
        stats = {
            "false_positives_synced": 0,
            "patches_synced": 0,
            "new_memories": 0,
            "reinforced_memories": 0,
        }

        for fp in get_false_positive_summaries(limit=30):
            title = str(fp.get("title", "")).strip()
            if not title:
                continue
            res = upsert_episodic_memory(
                project_key=proj,
                memory_type="false_positive",
                summary=f"Confirmed false positive: {title}",
                category=str(fp.get("category", "General")),
                file_path=str(fp.get("file_path", "")),
                resolution_note="Marked as false_positive by analyst; do not re-alert unless code changes.",
                confidence=0.95,
                cycle_num=cycle_num,
            )
            stats["false_positives_synced"] += 1
            stats["new_memories" if res["is_new"] else "reinforced_memories"] += 1

        for issue in get_resolved_patched_issues(limit=20):
            title = str(issue.get("title", "")).strip()
            if not title:
                continue
            patch_summary = _summarize_patch_diff(str(issue.get("patch_diff", "")))
            is_resolved = str(issue.get("status", "")).lower() == "resolved"
            mem_type = "approved_patch" if patch_summary else "resolved_fix"
            note_parts = [str(issue.get("remediation", "")).strip()]
            if patch_summary:
                note_parts.append(f"Patch highlights: {patch_summary}")
            if is_resolved and issue.get("updated_by"):
                note_parts.append(f"Resolved by {issue['updated_by']}")

            res = upsert_episodic_memory(
                project_key=proj,
                memory_type=mem_type,
                summary=f"Previously fixed/patched issue: {title}",
                category=str(issue.get("category", "General")),
                file_path=str(issue.get("file_path", "")),
                resolution_note=" | ".join(p for p in note_parts if p),
                confidence=0.9 if is_resolved else 0.75,
                cycle_num=cycle_num,
            )
            stats["patches_synced"] += 1
            stats["new_memories" if res["is_new"] else "reinforced_memories"] += 1

        return stats

    def build_audit_memory_context(
        self,
        project_key: Optional[str] = None,
        file_paths: Optional[List[str]] = None,
        limit: int = 12,
    ) -> str:
        """Builds a compact, project-scoped episodic memory context block for upcoming audit cycles."""
        proj = normalize_project_key(project_key)
        memories = get_episodic_memories(project_key=proj, limit=max(limit * 2, 24))
        if not memories:
            return "No project episodic memory recorded yet."

        target_files = {fp.strip().lower().replace("\\", "/") for fp in (file_paths or []) if fp.strip()}
        if target_files:
            memories.sort(
                key=lambda m: (
                    1 if str(m.get("file_path", "")).strip().lower() in target_files else 0,
                    float(m.get("confidence", 0.0)),
                    int(m.get("hits", 0)),
                ),
                reverse=True,
            )

        selected = memories[:limit]
        grouped: Dict[str, List[Dict[str, Any]]] = {
            "false_positive": [],
            "approved_patch": [],
            "recurring_risk": [],
        }
        for mem in selected:
            mtype = mem.get("memory_type", "audit_lesson")
            if mtype == "false_positive":
                grouped["false_positive"].append(mem)
            elif mtype in ("approved_patch", "resolved_fix"):
                grouped["approved_patch"].append(mem)
            else:
                grouped["recurring_risk"].append(mem)

        sections: List[str] = [f"Project Episodic Memory (`{proj}`):"]
        if grouped["false_positive"]:
            sections.append("Confirmed False Positives to Ignore:")
            for m in grouped["false_positive"]:
                loc = f" in `{m['file_path']}`" if m.get("file_path") else ""
                sections.append(f"- {m['summary']}{loc} (hits={m['hits']})")

        if grouped["approved_patch"]:
            sections.append("Previously Approved Patches & Resolved Fixes (watch for regressions):")
            for m in grouped["approved_patch"]:
                loc = f" in `{m['file_path']}`" if m.get("file_path") else ""
                note = f" — {m['resolution_note'][:180]}" if m.get("resolution_note") else ""
                sections.append(f"- {m['summary']}{loc}{note}")

        if grouped["recurring_risk"]:
            sections.append("Project Recurring Risks & Lessons:")
            for m in grouped["recurring_risk"]:
                loc = f" in `{m['file_path']}`" if m.get("file_path") else ""
                sections.append(f"- [{m['category']}] {m['summary']}{loc} (seen {m['hits']}x)")

        return "\n".join(sections)

    def learn_from_report(
        self,
        router: LLMRouter,
        cycle_num: int,
        report_result: AgentResult,
        on_activity: Optional[Callable[[str], None]] = None,
        project_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if on_activity:
            on_activity(f"Cycle #{cycle_num}: PatternLearnerAgent extracting bug patterns & episodic memory...")

        proj = normalize_project_key(project_key)
        episodic_stats = self.sync_episodic_memory(project_key=proj, cycle_num=cycle_num)

        if report_result.severity == "INFO":
            return {
                "new_patterns": 0,
                "reinforced_patterns": 0,
                "patterns": [],
                "episodic_memories": episodic_stats,
            }

        prompt = (
            f"Analyze the following Cycle #{cycle_num} security audit report (Severity: {report_result.severity}) "
            f"and extract up to 3 generalized defensive bug patterns as a JSON array:\n\n"
            f"{report_result.summary}"
        )

        raw_reply, _ = router.generate_text(
            agent_name=self.name,
            system_instruction=self.system_instruction,
            prompt=prompt,
            temperature=self.temperature,
        )

        extracted = self._parse_json_array(raw_reply)
        new_count = 0
        reinforced_count = 0
        saved_names: List[str] = []

        for item in extracted[:3]:
            if not isinstance(item, dict):
                continue
            name = str(item.get("pattern_name", "")).strip()
            desc = str(item.get("description", "")).strip()
            rem = str(item.get("remediation", "")).strip()
            if not name or not desc or not rem:
                continue

            sev = str(item.get("severity", "LOW")).upper()
            if sev not in ("HIGH", "MEDIUM", "LOW"):
                sev = "LOW"

            category = str(item.get("category", "General"))
            valid_regex = self._validate_regex(str(item.get("regex_signature", "")))
            is_new = upsert_pattern(
                pattern_name=name,
                category=category,
                severity=sev,
                language=str(item.get("language", "any")),
                regex_signature=valid_regex,
                description=desc,
                remediation=rem,
            )
            saved_names.append(name)
            if is_new:
                new_count += 1
            else:
                reinforced_count += 1

            ep_res = upsert_episodic_memory(
                project_key=proj,
                memory_type="recurring_risk",
                summary=f"{name}: {desc}",
                category=category,
                resolution_note=rem,
                confidence=0.85 if sev == "HIGH" else 0.75,
                cycle_num=cycle_num,
            )
            episodic_stats["new_memories" if ep_res["is_new"] else "reinforced_memories"] += 1

        logger.info(
            f"[PatternLearnerAgent] Cycle #{cycle_num}: {new_count} new, {reinforced_count} reinforced patterns; "
            f"episodic new={episodic_stats['new_memories']}, reinforced={episodic_stats['reinforced_memories']}."
        )
        return {
            "new_patterns": new_count,
            "reinforced_patterns": reinforced_count,
            "patterns": saved_names,
            "episodic_memories": episodic_stats,
        }

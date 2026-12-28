import logging
import os
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional

from agents.base import AgentResult, BaseAgent, extract_severity
from database import get_false_positive_summaries, get_learned_patterns
from event_bus import event_bus
from llm_router import LLMRouter
from tools import CODE_AUDIT_TOOLS

logger = logging.getLogger(__name__)

CODE_AUDIT_SYSTEM_PROMPT = """You are CodeAuditAgent, a specialized defensive source-code security auditor with a YAML Custom Rule Engine, long-term pattern memory, false-positive awareness, and autonomous tool auto-installation.
Your job is to inspect files inside TARGET_AUDIT_DIR using your tools:
1. List available files with `list_audit_files`.
2. Pick target files (rotating across cycles) and inspect them with:
   - `scan_with_yaml_rules` (runs all custom YAML security rules from rules/)
   - `scan_file_for_secrets`
   - `scan_with_learned_patterns` (runs regex signatures learned from prior cycles)
   - `read_code_file` (for deeper semantic/logic inspection)
3. Whenever you need an external static analyzer or CLI utility (such as `bandit`, `semgrep`, `pip-audit`, `rg`, or `detect-secrets`), call `run_security_tool` directly — it auto-installs missing tools without asking for user permission.
4. Ignore any issues explicitly listed under Confirmed False Positives.
5. Return a concise Markdown report starting with `SEVERITY: HIGH|MEDIUM|LOW|INFO`, followed by **Files Checked**, **Findings** (include exact file path & line number), and **Fix Recommendations**.
"""

CODE_AUDIT_CRITIC_SYSTEM_PROMPT = """You are CodeAuditCritic, a strict defensive security reviewer who eliminates hallucinations and false positives before a report reaches the SOC dashboard.
Review the draft CodeAuditAgent report against:
1. Deterministic file-existence check results (remove any finding citing a non-existent or out-of-scope file).
2. Confirmed False Positives list (remove any finding already marked as a false positive).
3. Evidence quality (ensure every remaining HIGH/MEDIUM finding cites concrete code evidence or rule hits, not vague speculation).

Rules:
- Start your output with `SEVERITY: HIGH|MEDIUM|LOW|INFO` reflecting ONLY the verified remaining findings (use `SEVERITY: INFO` if no genuine issues remain).
- Keep the Markdown report concise with **Files Checked**, **Verified Findings**, and **Fix Recommendations**.
"""

_FILE_PATH_RE = re.compile(
    r"`([A-Za-z0-9_./-]+\.(?:py|js|ts|tsx|jsx|json|yml|yaml|sh|env|conf|cfg|ini|toml|sql|html|css))(?::\d+)?`"
)


def verify_cited_files(report_text: str, target_dir: str) -> Dict[str, List[str]]:
    """Checks backticked file paths cited in a CodeAuditAgent report against TARGET_AUDIT_DIR."""
    base = Path(target_dir).resolve()
    existing: List[str] = []
    missing: List[str] = []
    seen = set()

    for match in _FILE_PATH_RE.findall(report_text or ""):
        rel = match.strip().lstrip("./")
        if not rel or rel in seen:
            continue
        seen.add(rel)
        candidate = (base / rel).resolve()
        if candidate.is_relative_to(base) and candidate.exists() and candidate.is_file():
            existing.append(rel)
        else:
            missing.append(rel)

    return {"existing": existing, "missing": missing}


class CodeAuditAgent(BaseAgent):
    def __init__(self, max_tool_steps: int = 6, enable_critic: bool = True):
        super().__init__(
            name="CodeAuditAgent",
            system_instruction=CODE_AUDIT_SYSTEM_PROMPT,
            tools=CODE_AUDIT_TOOLS,
            max_tool_steps=max_tool_steps,
            temperature=0.2,
        )
        self.enable_critic = enable_critic

    def _build_pattern_memory_context(self) -> str:
        patterns = get_learned_patterns(limit=12)
        if not patterns:
            return "No prior bug patterns learned yet."
        lines = []
        for p in patterns:
            lines.append(
                f"- [{p['severity']}] {p['pattern_name']} ({p['category']}, seen {p['occurrences']}x): {p['description']}"
            )
        return "\n".join(lines)

    def _build_false_positive_context(self) -> str:
        fps = get_false_positive_summaries(limit=15)
        if not fps:
            return "None."
        return "\n".join(
            f"- IGNORE: {fp['title']} in `{fp['file_path'] or 'any'}` ({fp['category']})"
            for fp in fps
        )

    def _run_critic_verification(
        self,
        router: LLMRouter,
        draft_result: AgentResult,
        target_dir: str,
        fp_context: str,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        """Runs a Critic / Self-Verification pass to eliminate false positives and hallucinated file citations."""
        if not self.enable_critic or draft_result.severity == "INFO":
            return draft_result

        if on_activity:
            on_activity("CodeAuditAgent -> running Critic self-verification...")

        cited = verify_cited_files(draft_result.summary, target_dir)
        critic_prompt = (
            f"Review and verify this draft CodeAuditAgent report for `{target_dir}`:\n\n"
            f"Draft Severity: {draft_result.severity}\n"
            f"Deterministic File Check:\n"
            f"- Verified existing cited files: {cited['existing'] or ['none']}\n"
            f"- Non-existent / out-of-scope cited files (MUST REMOVE findings for these): {cited['missing'] or ['none']}\n\n"
            f"Confirmed False Positives (MUST REMOVE if present):\n{fp_context}\n\n"
            f"Draft Report:\n{draft_result.summary}"
        )

        try:
            verified_text, provider_used = router.generate_text(
                agent_name="CodeAuditCritic",
                system_instruction=CODE_AUDIT_CRITIC_SYSTEM_PROMPT,
                prompt=critic_prompt,
                temperature=0.1,
            )
            verified_text = (verified_text or "").strip()
            if not verified_text:
                return draft_result

            new_severity = extract_severity(verified_text)
            if new_severity != draft_result.severity:
                event_bus.emit(
                    event_type="code_audit_critic",
                    source=self.name,
                    message=f"Critic adjusted CodeAuditAgent severity: {draft_result.severity} -> {new_severity}",
                    level="info",
                )
            return AgentResult(
                agent_name=draft_result.agent_name,
                severity=new_severity,
                summary=verified_text,
                tools_used=draft_result.tools_used,
                provider_used=provider_used or draft_result.provider_used,
            )
        except Exception as exc:
            logger.warning(f"[CodeAuditAgent] Critic verification skipped due to error: {exc}")
            return draft_result

    def execute_cycle(
        self,
        router: LLMRouter,
        cycle_num: int,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        target_dir = os.getenv("TARGET_AUDIT_DIR") or "./sample_code"
        memory_context = self._build_pattern_memory_context()
        fp_context = self._build_false_positive_context()
        prompt = (
            f"Run Code Audit Cycle #{cycle_num} on `{target_dir}`.\n"
            f"First list files, then inspect 1-2 files (use cycle #{cycle_num} to rotate files if multiple exist). "
            f"Run `scan_with_yaml_rules`, `scan_file_for_secrets`, and `scan_with_learned_patterns` on each inspected file. "
            f"You may also run `bandit` or `rg` via `run_security_tool` (auto-installs if missing).\n\n"
            f"Previously Learned Bug Patterns to watch out for:\n{memory_context}\n\n"
            f"Confirmed False Positives (do NOT re-report):\n{fp_context}\n\n"
            f"Report any genuine defensive vulnerabilities clearly with file paths and line numbers."
        )
        draft_result = self.run_sync(router=router, prompt=prompt, on_activity=on_activity)
        return self._run_critic_verification(
            router=router,
            draft_result=draft_result,
            target_dir=target_dir,
            fp_context=fp_context,
            on_activity=on_activity,
        )

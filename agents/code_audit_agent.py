import os
from typing import Callable, Optional
from database import get_learned_patterns, get_false_positive_summaries
from llm_router import LLMRouter
from agents.base import BaseAgent, AgentResult
from tools import CODE_AUDIT_TOOLS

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


class CodeAuditAgent(BaseAgent):
    def __init__(self, max_tool_steps: int = 6):
        super().__init__(
            name="CodeAuditAgent",
            system_instruction=CODE_AUDIT_SYSTEM_PROMPT,
            tools=CODE_AUDIT_TOOLS,
            max_tool_steps=max_tool_steps,
            temperature=0.2,
        )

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
        return self.run_sync(router=router, prompt=prompt, on_activity=on_activity)

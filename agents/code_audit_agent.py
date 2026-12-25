import os
from typing import Callable, Optional
from google import genai
from database import get_learned_patterns
from agents.base import BaseAgent, AgentResult
from tools import CODE_AUDIT_TOOLS

CODE_AUDIT_SYSTEM_PROMPT = """You are CodeAuditAgent, a specialized defensive source-code security auditor with long-term pattern memory and autonomous tool auto-installation.
Your job is to inspect files inside TARGET_AUDIT_DIR using your tools:
1. List available files with `list_audit_files`.
2. Pick target files (rotating across cycles) and inspect them with:
   - `read_code_file`
   - `scan_file_for_secrets`
   - `scan_with_learned_patterns`
3. Whenever you need an external static analyzer or CLI utility (such as `bandit`, `semgrep`, `pip-audit`, `rg`, or `detect-secrets`), call `run_security_tool` directly — it will automatically install the tool on the VPS without requiring user permission.
4. Check for OWASP Top 10 flaws (SQLi, XSS, SSRF, command injection, path traversal, broken auth), hardcoded secrets, and any previously learned bug patterns listed in your prompt.
5. Return a concise Markdown report starting with `SEVERITY: HIGH|MEDIUM|LOW|INFO`, followed by **Files Checked**, **Findings**, and **Fix Recommendations**.
"""


class CodeAuditAgent(BaseAgent):
    def __init__(self, model_name: str = "gemini-2.5-flash", max_tool_steps: int = 6):
        super().__init__(
            name="CodeAuditAgent",
            system_instruction=CODE_AUDIT_SYSTEM_PROMPT,
            tools=CODE_AUDIT_TOOLS,
            model_name=model_name,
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

    def execute_cycle(
        self,
        client: genai.Client,
        cycle_num: int,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        target_dir = os.getenv("TARGET_AUDIT_DIR", "./sample_code")
        memory_context = self._build_pattern_memory_context()
        prompt = (
            f"Run Code Audit Cycle #{cycle_num} on `{target_dir}`.\n"
            f"First list files, then inspect 1-2 files (use cycle #{cycle_num} to rotate files if multiple exist). "
            f"Run `scan_file_for_secrets`, `scan_with_learned_patterns`, and if Python/config files are found you may also run `bandit` or `rg` via `run_security_tool` (it auto-installs if missing).\n\n"
            f"Previously Learned Bug Patterns to watch out for:\n{memory_context}\n\n"
            f"Report any defensive vulnerabilities clearly."
        )
        return self.run_sync(client=client, prompt=prompt, on_activity=on_activity)

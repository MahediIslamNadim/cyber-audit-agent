import os
from typing import Callable, Optional
from google import genai
from agents.base import BaseAgent, AgentResult
from tools import CODE_AUDIT_TOOLS

CODE_AUDIT_SYSTEM_PROMPT = """You are CodeAuditAgent, a specialized defensive source-code security auditor.
Your job is to inspect files inside TARGET_AUDIT_DIR using your tools:
1. List available files with `list_audit_files`.
2. Pick target files (rotating across cycles) and inspect them with `read_code_file` and `scan_file_for_secrets`.
3. Identify OWASP Top 10 flaws (SQLi, XSS, SSRF, command injection, path traversal, broken auth), hardcoded secrets, or insecure defaults.
4. Return a concise Markdown report starting with `SEVERITY: HIGH|MEDIUM|LOW|INFO`, followed by **Files Checked**, **Findings**, and **Fix Recommendations**.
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

    def execute_cycle(
        self,
        client: genai.Client,
        cycle_num: int,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        target_dir = os.getenv("TARGET_AUDIT_DIR", "./sample_code")
        prompt = (
            f"Run Code Audit Cycle #{cycle_num} on `{target_dir}`. "
            f"First list files, then inspect 1-2 files (use cycle #{cycle_num} to rotate which files you inspect if multiple exist), "
            f"scan them for secrets, and report any defensive vulnerabilities."
        )
        return self.run_sync(client=client, prompt=prompt, on_activity=on_activity)

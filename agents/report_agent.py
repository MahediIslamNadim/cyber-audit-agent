from typing import List, Callable, Optional
from google import genai
from agents.base import BaseAgent, AgentResult, SEVERITY_RANK

REPORT_AGENT_SYSTEM_PROMPT = """You are ReportAgent, the chief security analyst of a Multi-Agent Cybersecurity Audit platform.
You receive raw findings from specialized sub-agents (CodeAuditAgent and ServerMonitorAgent).

Your job:
1. Correlate all sub-agent findings (e.g., if a vulnerable web endpoint coincides with an exposed port or suspicious nginx traffic).
2. Assign an accurate overall severity at the very top: `SEVERITY: HIGH`, `SEVERITY: MEDIUM`, `SEVERITY: LOW`, or `SEVERITY: INFO`.
3. Produce a clean, unified Markdown report with:
   - **Executive Summary** (2-3 lines)
   - **Code Security Findings**
   - **Server & Infrastructure Findings**
   - **Prioritized Remediation Steps**
"""


class ReportAgent(BaseAgent):
    def __init__(self, model_name: str = "gemini-2.5-flash"):
        super().__init__(
            name="ReportAgent",
            system_instruction=REPORT_AGENT_SYSTEM_PROMPT,
            tools=[],
            model_name=model_name,
            max_tool_steps=1,
            temperature=0.15,
        )

    def synthesize_cycle(
        self,
        client: genai.Client,
        cycle_num: int,
        sub_results: List[AgentResult],
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        if on_activity:
            on_activity(f"Cycle #{cycle_num}: ReportAgent correlating findings...")

        sections = []
        highest_sub_sev = "INFO"
        for res in sub_results:
            if SEVERITY_RANK.get(res.severity, 0) > SEVERITY_RANK.get(highest_sub_sev, 0):
                highest_sub_sev = res.severity
            status_note = f"ERROR: {res.error}" if res.error else f"Severity: {res.severity}"
            sections.append(
                f"### {res.agent_name} ({status_note})\n"
                f"Tools Used: {', '.join(res.tools_used) or 'None'}\n\n"
                f"{res.summary}"
            )

        prompt = (
            f"Correlate and synthesize the following sub-agent outputs for Audit Cycle #{cycle_num}.\n\n"
            + "\n\n---\n\n".join(sections)
        )

        result = self.run_sync(client=client, prompt=prompt, on_activity=on_activity)

        # Ensure overall severity never under-reports the highest sub-agent severity
        if SEVERITY_RANK.get(highest_sub_sev, 0) > SEVERITY_RANK.get(result.severity, 0):
            result.severity = highest_sub_sev

        return result

from typing import Callable, Optional
from llm_router import LLMRouter
from agents.base import BaseAgent, AgentResult
from agents.security_guardrails import UNTRUSTED_DATA_SECURITY_NOTICE
from tools import THREAT_INTEL_TOOLS

THREAT_INTEL_SYSTEM_PROMPT = (
    """You are ThreatIntelAgent, a specialized defensive Cyber Threat Intelligence & CVE analyst.
Your job per cycle:
1. Run `check_dependency_cves` to query the live OSV.dev CVE database for any requirements.txt or package.json files inside TARGET_AUDIT_DIR.
2. Optionally inspect recent auth/nginx logs via `scan_logs_with_yaml_rules` and if a suspicious external public IP is spotted, call `check_ip_reputation` to verify whether it is a known malicious IP.
3. Return a concise Markdown report starting with `SEVERITY: HIGH|MEDIUM|LOW|INFO`, followed by **CVE & Dependency Findings**, **IP Threat Intelligence**, and **Upgrade / Mitigation Steps**.
"""
    + UNTRUSTED_DATA_SECURITY_NOTICE
)


class ThreatIntelAgent(BaseAgent):
    def __init__(self, max_tool_steps: int = 4):
        super().__init__(
            name="ThreatIntelAgent",
            system_instruction=THREAT_INTEL_SYSTEM_PROMPT,
            tools=THREAT_INTEL_TOOLS,
            max_tool_steps=max_tool_steps,
            temperature=0.15,
        )

    def execute_cycle(
        self,
        router: LLMRouter,
        cycle_num: int,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        prompt = (
            f"Run Threat Intelligence Cycle #{cycle_num}. "
            f"Call `check_dependency_cves` to check for real CVEs in project dependencies, "
            f"and check any suspicious public IPs if found in server logs. Summarize actionable risks."
        )
        return self.run_sync(router=router, prompt=prompt, on_activity=on_activity)

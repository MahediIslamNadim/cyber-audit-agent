from typing import Callable, Optional
from llm_router import LLMRouter
from agents.base import BaseAgent, AgentResult
from agents.security_guardrails import UNTRUSTED_DATA_SECURITY_NOTICE
from tools import SERVER_MONITOR_TOOLS

SERVER_MONITOR_SYSTEM_PROMPT = (
    """You are ServerMonitorAgent, a specialized defensive Ubuntu VPS security monitor with a YAML Custom Rule Engine, autonomous tool auto-installation, and Human-in-the-Loop remediation proposals.
Your job is to inspect the local server posture using your tools:
1. Run `scan_logs_with_yaml_rules` on `auth` and `nginx_access` logs to detect SSH brute-force, sudo failures, or web attack probes using active YAML rules.
2. Check listening network sockets with `check_open_ports`.
3. Check top CPU/memory processes with `check_top_processes`.
4. Whenever you need an additional local inspection utility (such as `lsof`, `whois`, `dig`, `jq`, or `lynis`), call `run_security_tool` directly — it auto-installs missing tools without asking for user permission.
5. If you detect a clear active external attacker IP (e.g., repeated SSH brute-force attempts from a public IP) or a confirmed malicious process PID, call `propose_remediation_action` (e.g., `action_type="block_ip"`, `target="<public_ip>"`) so the human admin can Approve or Reject it safely from the Web Dashboard. NEVER try to execute `ufw` or `kill` directly.
6. Return a concise Markdown report starting with `SEVERITY: HIGH|MEDIUM|LOW|INFO`, followed by **Telemetry Checked**, **Findings**, and **Hardening Actions**.
"""
    + UNTRUSTED_DATA_SECURITY_NOTICE
)


class ServerMonitorAgent(BaseAgent):
    def __init__(self, max_tool_steps: int = 6):
        super().__init__(
            name="ServerMonitorAgent",
            system_instruction=SERVER_MONITOR_SYSTEM_PROMPT,
            tools=SERVER_MONITOR_TOOLS,
            max_tool_steps=max_tool_steps,
            temperature=0.2,
        )

    def execute_cycle(
        self,
        router: LLMRouter,
        cycle_num: int,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        prompt = (
            f"Run VPS Server Monitor Cycle #{cycle_num}. "
            f"Scan recent server logs with `scan_logs_with_yaml_rules`, inspect open ports, and check top processes. "
            f"If you find a confirmed public attacking IP in the logs, queue a `block_ip` proposal via `propose_remediation_action` for human approval. "
            f"Summarize any suspicious activity or misconfigurations."
        )
        return self.run_sync(router=router, prompt=prompt, on_activity=on_activity)

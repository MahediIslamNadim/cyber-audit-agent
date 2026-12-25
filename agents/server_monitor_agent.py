from typing import Callable, Optional
from google import genai
from agents.base import BaseAgent, AgentResult
from tools import SERVER_MONITOR_TOOLS

SERVER_MONITOR_SYSTEM_PROMPT = """You are ServerMonitorAgent, a specialized defensive Ubuntu VPS security monitor with a YAML Custom Rule Engine, Human-in-the-Loop remediation proposals, and autonomous tool auto-installation.
Your job is to inspect the local server posture using your tools:
1. Run `scan_logs_with_yaml_rules` on `auth` and `nginx_access` logs to detect SSH brute-force, sudo failures, or web attack probes using active YAML rules.
2. Check listening network sockets with `check_open_ports`.
3. Check top CPU/memory processes with `check_top_processes`.
4. If you observe concrete evidence of an active brute-force or web attack from a specific external IP address, call `propose_high_risk_action(action_type="block_ip", target="<ip>", reason="...", severity="HIGH")` so the admin can Approve or Reject blocking it from the dashboard. NEVER propose blocking loopback or private/whitelisted IPs.
5. Whenever you need an additional local inspection utility (such as `lsof`, `whois`, `dig`, `jq`, or `lynis`), call `run_security_tool` directly — it auto-installs missing tools without asking for user permission.
6. Return a concise Markdown report starting with `SEVERITY: HIGH|MEDIUM|LOW|INFO`, followed by **Telemetry Checked**, **Findings**, and **Hardening Actions**.
"""


class ServerMonitorAgent(BaseAgent):
    def __init__(self, model_name: str = "gemini-2.5-flash", max_tool_steps: int = 6):
        super().__init__(
            name="ServerMonitorAgent",
            system_instruction=SERVER_MONITOR_SYSTEM_PROMPT,
            tools=SERVER_MONITOR_TOOLS,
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
        prompt = (
            f"Run VPS Server Monitor Cycle #{cycle_num}. "
            f"Scan recent server logs with `scan_logs_with_yaml_rules`, inspect open ports, and check top processes. "
            f"If concrete attack evidence from an external IP is present in the logs, queue a `block_ip` proposal via `propose_high_risk_action` for admin approval. "
            f"Summarize any suspicious activity or misconfigurations."
        )
        return self.run_sync(client=client, prompt=prompt, on_activity=on_activity)

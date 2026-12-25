from typing import Callable, Optional
from google import genai
from agents.base import BaseAgent, AgentResult
from tools import SERVER_MONITOR_TOOLS

SERVER_MONITOR_SYSTEM_PROMPT = """You are ServerMonitorAgent, a specialized defensive Ubuntu VPS security monitor.
Your job is to inspect the local server posture using your read-only tools:
1. Check listening network sockets with `check_open_ports`.
2. Check top CPU/memory processes with `check_top_processes`.
3. Inspect recent server logs (`auth`, `nginx_error`, `nginx_access`) with `check_server_logs`.
4. Detect SSH brute-force patterns, unexpected public listening ports, suspicious processes, or web server anomalies.
5. Return a concise Markdown report starting with `SEVERITY: HIGH|MEDIUM|LOW|INFO`, followed by **Telemetry Checked**, **Findings**, and **Hardening Actions**.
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
            f"Inspect open ports, top processes, and recent auth/nginx logs (if readable). "
            f"Summarize any suspicious activity or misconfigurations."
        )
        return self.run_sync(client=client, prompt=prompt, on_activity=on_activity)

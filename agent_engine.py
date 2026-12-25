import os
import json
import asyncio
import logging
from datetime import datetime
from dotenv import load_dotenv
from google import genai
from google.genai import types
from database import save_finding
from tools import AGENT_TOOLS, TOOL_MAP

load_dotenv()
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

SYSTEM_INSTRUCTION = """You are an autonomous Defensive Cybersecurity AI Agent running on an Ubuntu VPS.
Every 15 minutes, you automatically inspect the local authorized codebase and server security posture.

Your workflow per cycle:
1. Use your available tools to inspect files in TARGET_AUDIT_DIR, scan for hardcoded secrets, check open ports, top processes, and server logs.
2. Focus on defensive findings: OWASP Top 10 code flaws, misconfigurations, exposed ports, suspicious auth log patterns, or hardcoded credentials.
3. After gathering evidence from tools, produce a concise, structured security report in Markdown:
   - Start with `SEVERITY: HIGH`, `SEVERITY: MEDIUM`, `SEVERITY: LOW`, or `SEVERITY: INFO`
   - **Scope Checked:** What files/logs/ports you inspected
   - **Findings:** Exact issues found (or confirm clean status)
   - **Remediation:** Actionable defensive fixes
"""


class CyberAuditAgent:
    def __init__(self):
        self.stop_event = asyncio.Event()
        self.pause_event = asyncio.Event()
        self.pause_event.set()
        self.run_now_event = asyncio.Event()

        self.task: asyncio.Task | None = None
        self.iteration: int = 0
        self.state: str = "stopped"  # stopped | running | sleeping | paused | stopping
        self.current_activity: str = "Idle"
        self.last_error: str | None = None
        self.last_run_at: str | None = None
        self.next_run_in_seconds: int = 0

        self.interval_minutes: float = float(os.getenv("INTERVAL_MINUTES", "15"))
        self.retry_seconds: int = int(os.getenv("ERROR_RETRY_SECONDS", "30"))
        self.max_tool_steps: int = int(os.getenv("MAX_TOOL_STEPS", "6"))
        self.model_name: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

        api_key = os.getenv("GEMINI_API_KEY", "")
        self.client = genai.Client(api_key=api_key) if api_key else None

    def _run_agent_cycle_sync(self, step_num: int) -> tuple[str, str, list[str]]:
        """Executes a multi-step Gemini tool-calling agent session synchronously."""
        if not self.client:
            raise ValueError("GEMINI_API_KEY is missing in .env")

        tools_called: list[str] = []
        config = types.GenerateContentConfig(
            system_instruction=SYSTEM_INSTRUCTION,
            tools=AGENT_TOOLS,
            temperature=0.2,
        )

        contents = [
            types.Content(
                role="user",
                parts=[
                    types.Part.from_text(
                        text=(
                            f"Run automated defensive security audit cycle #{step_num}. "
                            f"Inspect available code files (rotate focus if multiple exist), "
                            f"check for secrets, check open ports, and review recent server logs if readable. "
                            f"Then summarize your findings."
                        )
                    )
                ],
            )
        ]

        final_text = ""

        for _ in range(self.max_tool_steps):
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=contents,
                config=config,
            )

            function_calls = response.function_calls
            if not function_calls:
                final_text = (response.text or "Audit completed with no output.").strip()
                break

            # Append model's tool-call turn
            if response.candidates and response.candidates[0].content:
                contents.append(response.candidates[0].content)

            # Execute each requested tool safely
            tool_response_parts = []
            for call in function_calls:
                fn_name = call.name
                fn_args = dict(call.args) if call.args else {}
                tools_called.append(fn_name)
                self.current_activity = f"Cycle #{step_num}: Running tool `{fn_name}`..."
                logging.info(f"[Cycle #{step_num}] Tool call: {fn_name}({fn_args})")

                fn = TOOL_MAP.get(fn_name)
                if fn:
                    try:
                        result = fn(**fn_args)
                    except Exception as tool_err:
                        result = {"error": str(tool_err)}
                else:
                    result = {"error": f"Unknown tool: {fn_name}"}

                tool_response_parts.append(
                    types.Part.from_function_response(
                        name=fn_name,
                        response={"result": json.loads(json.dumps(result, default=str))},
                    )
                )

            contents.append(types.Content(role="user", parts=tool_response_parts))
        else:
            # Force a final summary if max tool steps reached
            summary_resp = self.client.models.generate_content(
                model=self.model_name,
                contents=contents
                + [
                    types.Content(
                        role="user",
                        parts=[types.Part.from_text(text="Provide your final concise security report now.")],
                    )
                ],
                config=types.GenerateContentConfig(system_instruction=SYSTEM_INSTRUCTION),
            )
            final_text = (summary_resp.text or "Audit reached max tool steps.").strip()

        severity = "INFO"
        upper = final_text.upper()
        for level in ("HIGH", "MEDIUM", "LOW"):
            if f"SEVERITY: {level}" in upper or f"**{level}**" in upper:
                severity = level
                break

        return severity, final_text, sorted(set(tools_called))

    async def _interruptible_wait(self, total_seconds: int) -> None:
        """Waits for total_seconds while responding immediately to Pause, Stop, or Run Now."""
        self.next_run_in_seconds = total_seconds
        self.run_now_event.clear()

        while self.next_run_in_seconds > 0:
            if self.stop_event.is_set():
                return
            if self.run_now_event.is_set():
                self.run_now_event.clear()
                self.next_run_in_seconds = 0
                return

            # If paused, freeze countdown until resumed or stopped
            if not self.pause_event.is_set():
                self.state = "paused"
                self.current_activity = "Paused by user"
                await self.pause_event.wait()
                if self.stop_event.is_set():
                    return
                self.state = "sleeping"

            self.current_activity = f"Waiting for next 15-min cycle ({self.next_run_in_seconds}s)"
            await asyncio.sleep(1)
            self.next_run_in_seconds -= 1

    async def _loop(self) -> None:
        interval_seconds = max(10, int(self.interval_minutes * 60))
        logging.info(f"Full Automation AI Agent Loop started (Interval: {self.interval_minutes} min).")

        while not self.stop_event.is_set():
            await self.pause_event.wait()
            if self.stop_event.is_set():
                break

            self.iteration += 1
            self.state = "running"
            self.next_run_in_seconds = 0
            self.current_activity = f"Cycle #{self.iteration}: AI Agent analyzing targets..."

            try:
                severity, report_text, tools_used = await asyncio.to_thread(
                    self._run_agent_cycle_sync, self.iteration
                )
                target_label = f"Auto-Audit Cycle #{self.iteration} ({os.getenv('TARGET_AUDIT_DIR', './sample_code')})"
                save_finding(
                    iteration=self.iteration,
                    target=target_label,
                    severity=severity,
                    report=report_text,
                    tools_used=", ".join(tools_used),
                )
                self.last_error = None
                self.last_run_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                logging.info(f"[Cycle #{self.iteration}] Completed -> {severity} | Tools: {tools_used}")

                if self.stop_event.is_set():
                    break

                self.state = "sleeping"
                await self._interruptible_wait(interval_seconds)

            except Exception as exc:
                self.last_error = str(exc)
                logging.error(f"[Cycle #{self.iteration}] Error: {exc}. Retrying in {self.retry_seconds}s...")
                self.state = "sleeping"
                await self._interruptible_wait(self.retry_seconds)

        self.state = "stopped"
        self.next_run_in_seconds = 0
        self.current_activity = "Stopped"
        logging.info("Full Automation AI Agent Loop stopped.")

    def start(self) -> str:
        if self.state == "paused":
            self.pause_event.set()
            self.state = "running"
            return "resumed"

        if self.task and not self.task.done():
            return "already_running"

        self.stop_event.clear()
        self.pause_event.set()
        self.run_now_event.clear()
        self.state = "running"
        self.task = asyncio.create_task(self._loop())
        return "started"

    def pause(self) -> str:
        if self.state not in ("running", "sleeping"):
            return "not_running"
        self.pause_event.clear()
        self.state = "paused"
        self.current_activity = "Paused by user"
        return "paused"

    def stop(self) -> str:
        if not self.task or self.task.done():
            self.state = "stopped"
            self.current_activity = "Stopped"
            return "already_stopped"
        self.stop_event.set()
        self.pause_event.set()
        self.run_now_event.set()
        self.state = "stopping"
        self.current_activity = "Stopping..."
        return "stopping"

    def trigger_run_now(self) -> str:
        if not self.task or self.task.done():
            return self.start()
        if self.state == "paused":
            self.pause_event.set()
        self.run_now_event.set()
        return "triggered_immediate_run"

import os
import asyncio
import logging
from pathlib import Path
from dotenv import load_dotenv
from google import genai
from database import save_finding

load_dotenv()
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

SUPPORTED_EXTENSIONS = {".py", ".js", ".ts", ".php", ".html", ".sql", ".json", ".yml", ".yaml", ".conf"}
MAX_FILE_CHARS = 12000


class CyberAuditAgent:
    def __init__(self):
        self.stop_event = asyncio.Event()
        self.pause_event = asyncio.Event()
        self.pause_event.set()

        self.task: asyncio.Task | None = None
        self.iteration: int = 0
        self.state: str = "stopped"  # stopped | running | paused | stopping
        self.last_error: str | None = None
        self.file_index: int = 0

        api_key = os.getenv("GEMINI_API_KEY", "")
        self.client = genai.Client(api_key=api_key) if api_key else None

    def _collect_target_files(self, target_dir: str) -> list[Path]:
        base = Path(target_dir)
        if not base.exists():
            return []
        if base.is_file():
            return [base]
        files = [
            p for p in base.rglob("*")
            if p.is_file()
            and p.suffix.lower() in SUPPORTED_EXTENSIONS
            and "venv" not in p.parts
            and ".git" not in p.parts
            and "__pycache__" not in p.parts
        ]
        return sorted(files)

    async def analyze_next_target(self, step_num: int) -> None:
        if not self.client:
            raise ValueError("GEMINI_API_KEY is not set in .env")

        target_dir = os.getenv("TARGET_AUDIT_DIR", "./sample_code")
        files = self._collect_target_files(target_dir)

        if files:
            target_file = files[self.file_index % len(files)]
            self.file_index += 1
            code_content = target_file.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_CHARS]
            target_label = str(target_file)
            prompt = (
                f"You are a defensive security code auditor (Audit Iteration #{step_num}).\n"
                f"Review the following file ({target_label}) for OWASP Top 10 weaknesses, "
                f"insecure configurations, or logic bugs.\n"
                f"Respond concisely with:\n"
                f"1. Severity (INFO / LOW / MEDIUM / HIGH)\n"
                f"2. Findings (specific line/pattern if any)\n"
                f"3. Defensive Remediation (how to fix safely)\n\n"
                f"```code\n{code_content}\n```"
            )
        else:
            target_label = f"{target_dir} (no source files found)"
            prompt = (
                f"You are a defensive security auditor (Iteration #{step_num}). "
                f"Provide one actionable defensive security hardening check for a Python/FastAPI "
                f"web server running on Ubuntu VPS, with a short remediation tip."
            )

        response = await asyncio.to_thread(
            self.client.models.generate_content,
            model="gemini-2.5-flash",
            contents=prompt,
        )

        report_text = (response.text or "No findings returned.").strip()
        severity = "INFO"
        upper = report_text.upper()
        for level in ("HIGH", "MEDIUM", "LOW"):
            if f"SEVERITY: {level}" in upper or f"SEVERITY ({level})" in upper or f"**{level}**" in upper:
                severity = level
                break

        save_finding(step_num, target_label, severity, report_text)
        self.last_error = None
        logging.info(f"[Step {step_num}] Audited {target_label} -> {severity}")

    async def _loop(self) -> None:
        loop_delay = float(os.getenv("LOOP_DELAY_SECONDS", "5"))
        retry_delay = float(os.getenv("ERROR_RETRY_SECONDS", "10"))
        logging.info("Continuous Audit Loop started.")

        while not self.stop_event.is_set():
            await self.pause_event.wait()
            if self.stop_event.is_set():
                break

            self.iteration += 1
            try:
                await self.analyze_next_target(self.iteration)
                await asyncio.sleep(loop_delay)
            except Exception as exc:
                self.last_error = str(exc)
                logging.error(f"[Step {self.iteration}] Error: {exc}. Retrying in {retry_delay}s...")
                await asyncio.sleep(retry_delay)

        self.state = "stopped"
        logging.info("Continuous Audit Loop stopped.")

    def start(self) -> str:
        if self.state == "paused":
            self.pause_event.set()
            self.state = "running"
            return "resumed"

        if self.task and not self.task.done():
            return "already_running"

        self.stop_event.clear()
        self.pause_event.set()
        self.state = "running"
        self.task = asyncio.create_task(self._loop())
        return "started"

    def pause(self) -> str:
        if self.state != "running":
            return "not_running"
        self.pause_event.clear()
        self.state = "paused"
        return "paused"

    def stop(self) -> str:
        if not self.task or self.task.done():
            self.state = "stopped"
            return "already_stopped"
        self.stop_event.set()
        self.pause_event.set()
        self.state = "stopping"
        return "stopping"

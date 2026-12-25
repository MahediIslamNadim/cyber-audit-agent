import os
import json
import asyncio
import logging
import subprocess
from pathlib import Path
from datetime import datetime
from database import get_recent_findings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)


class GitHubAutoPusher:
    """Exports audit findings to reports/ and pushes to GitHub every N minutes."""

    def __init__(self):
        self.enabled: bool = os.getenv("GITHUB_AUTO_PUSH", "true").lower() == "true"
        self.interval_minutes: float = float(os.getenv("GITHUB_PUSH_INTERVAL_MINUTES", "15"))
        self.branch: str = os.getenv("GITHUB_BRANCH", "main")
        self.reports_dir: Path = Path("reports")

        self.stop_event = asyncio.Event()
        self.push_now_event = asyncio.Event()
        self.task: asyncio.Task | None = None

        self.next_push_in_seconds: int = 0
        self.last_push_at: str | None = None
        self.last_push_status: str = "Not pushed yet"
        self.last_push_error: str | None = None
        self.total_pushes: int = 0

    def _export_reports(self) -> int:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        findings = get_recent_findings(limit=100)

        # 1. Save machine-readable JSON
        json_path = self.reports_dir / "findings.json"
        json_path.write_text(
            json.dumps(findings, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        # 2. Save human-readable Markdown summary
        md_lines = [
            "# Automated Cybersecurity Audit Reports",
            "",
            f"- **Last Exported:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"- **Total Reports Included:** {len(findings)}",
            "",
            "---",
            "",
        ]

        if not findings:
            md_lines.append("_No audit findings recorded yet._")
        else:
            for item in findings:
                md_lines.append(
                    f"## Cycle #{item['iteration']} — `{item['severity']}` ({item['created_at']})"
                )
                md_lines.append(f"**Target:** `{item['target']}`")
                if item.get("tools_used"):
                    md_lines.append(f"**Tools Used:** `{item['tools_used']}`")
                md_lines.append("")
                md_lines.append(item["report"])
                md_lines.append("")
                md_lines.append("---")
                md_lines.append("")

        md_path = self.reports_dir / "audit_summary.md"
        md_path.write_text("\n".join(md_lines), encoding="utf-8")
        return len(findings)

    def _run_git(self, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def push_once_sync(self) -> dict:
        """Exports reports and commits + pushes only the reports/ directory to GitHub."""
        try:
            count = self._export_reports()

            # Stage ONLY reports/ so .env or *.db are never accidentally pushed
            add_res = self._run_git(["add", "reports/"])
            if add_res.returncode != 0:
                raise RuntimeError(f"git add failed: {add_res.stderr.strip()}")

            # Check if there are staged changes
            diff_res = self._run_git(["diff", "--cached", "--quiet"])
            if diff_res.returncode == 0:
                self.last_push_status = "Skipped (no new changes)"
                self.last_push_error = None
                logging.info("[GitHub Sync] No new report changes to push.")
                return {"status": "no_changes", "reports_count": count}

            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            commit_msg = f"chore(reports): auto-sync {count} audit reports [{timestamp}]"
            commit_res = self._run_git(["commit", "-m", commit_msg])
            if commit_res.returncode != 0:
                raise RuntimeError(
                    f"git commit failed: {(commit_res.stderr or commit_res.stdout).strip()}"
                )

            push_res = self._run_git(["push", "origin", self.branch])
            if push_res.returncode != 0:
                raise RuntimeError(
                    f"git push failed: {(push_res.stderr or push_res.stdout).strip()}"
                )

            self.total_pushes += 1
            self.last_push_at = timestamp
            self.last_push_status = f"Pushed ({count} reports)"
            self.last_push_error = None
            logging.info(f"[GitHub Sync] Successfully pushed to origin/{self.branch}.")
            return {"status": "pushed", "reports_count": count, "pushed_at": timestamp}

        except Exception as exc:
            self.last_push_error = str(exc)
            self.last_push_status = "Push failed (will retry next cycle)"
            logging.error(f"[GitHub Sync] Error: {exc}")
            return {"status": "error", "error": str(exc)}

    async def _wait_interval(self, total_seconds: int) -> None:
        self.next_push_in_seconds = total_seconds
        self.push_now_event.clear()

        while self.next_push_in_seconds > 0:
            if self.stop_event.is_set():
                return
            if self.push_now_event.is_set():
                self.push_now_event.clear()
                self.next_push_in_seconds = 0
                return
            await asyncio.sleep(1)
            self.next_push_in_seconds -= 1

    async def _loop(self) -> None:
        interval_seconds = max(60, int(self.interval_minutes * 60))
        logging.info(
            f"[GitHub Sync] 15-min Auto-Push Scheduler started (every {self.interval_minutes} min)."
        )

        while not self.stop_event.is_set():
            await self._wait_interval(interval_seconds)
            if self.stop_event.is_set():
                break
            self.last_push_status = "Pushing to GitHub..."
            await asyncio.to_thread(self.push_once_sync)

        self.next_push_in_seconds = 0
        logging.info("[GitHub Sync] Auto-Push Scheduler stopped.")

    def start(self) -> str:
        if not self.enabled:
            self.last_push_status = "Disabled in .env"
            return "disabled"
        if self.task and not self.task.done():
            return "already_running"
        self.stop_event.clear()
        self.push_now_event.clear()
        self.task = asyncio.create_task(self._loop())
        return "started"

    def stop(self) -> str:
        if not self.task or self.task.done():
            return "already_stopped"
        self.stop_event.set()
        self.push_now_event.set()
        return "stopping"

    def trigger_push_now(self) -> str:
        if not self.task or self.task.done():
            self.enabled = True
            self.start()
        self.push_now_event.set()
        return "push_triggered"

import os
import asyncio
import logging
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from database import prune_old_records, get_daily_summary_stats
from event_bus import event_bus
from notifications import telegram_notifier
from rule_engine import rule_engine

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent
UPDATE_SCRIPT = PROJECT_ROOT / "scripts" / "daily_update.sh"
UPDATE_TIMEOUT_SECONDS = 300


def _env_int(key: str, default: int, min_val: int, max_val: int) -> int:
    raw = (os.getenv(key) or "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return max(min_val, min(val, max_val))
    except ValueError:
        return default


def _classify_update_failure(output: str) -> tuple[bool, str]:
    """Classifies daily_update.sh non-zero exit output into rollback status and machine-readable reason."""
    lowered = (output or "").lower()
    if "rolling back" in lowered or "pytest failed" in lowered:
        return True, "pytest_failed"
    if "fast-forward pull failed" in lowered or "uncommitted changes" in lowered:
        return False, "dirty_worktree_or_diverged"
    return False, "update_script_failed"


def check_for_code_updates() -> Dict[str, Any]:
    """
    Checks origin/main for newer commits (strictly read-only git fetch; NEVER pushes).
    Also reports whether the local working tree has uncommitted changes.
    """
    if not (PROJECT_ROOT / ".git").exists():
        return {"ok": False, "update_available": False, "note": "Not a git repository."}

    try:
        fetch = subprocess.run(
            ["git", "fetch", "origin", "main", "--quiet"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        if fetch.returncode != 0:
            return {
                "ok": False,
                "update_available": False,
                "error": (fetch.stderr or "git fetch failed").strip()[:200],
            }

        local_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        ).stdout.strip()

        remote_sha = subprocess.run(
            ["git", "rev-parse", "origin/main"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        ).stdout.strip()

        behind_res = subprocess.run(
            ["git", "rev-list", "--count", "HEAD..origin/main"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        behind_count = int(behind_res.stdout.strip() or "0") if behind_res.returncode == 0 else 0

        latest_msg = subprocess.run(
            ["git", "log", "-1", "--pretty=%s", "origin/main"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        ).stdout.strip()

        status_res = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        dirty_worktree = bool(status_res.returncode == 0 and status_res.stdout.strip())

        return {
            "ok": True,
            "update_available": behind_count > 0,
            "commits_behind": behind_count,
            "dirty_worktree": dirty_worktree,
            "local_sha": local_sha[:8],
            "remote_sha": remote_sha[:8],
            "latest_commit_message": latest_msg[:160],
            "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "update_available": False, "error": "git check timed out"}
    except Exception as exc:
        return {"ok": False, "update_available": False, "error": str(exc)}


def apply_code_update() -> Dict[str, Any]:
    """Runs scripts/daily_update.sh to fast-forward pull, run pytest, and restart safely."""
    if not UPDATE_SCRIPT.exists():
        return {"ok": False, "rolled_back": False, "error": "scripts/daily_update.sh not found."}

    try:
        res = subprocess.run(
            ["bash", str(UPDATE_SCRIPT)],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=UPDATE_TIMEOUT_SECONDS,
            check=False,
        )
        output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()[:2000]
        if res.returncode == 0:
            return {
                "ok": True,
                "returncode": 0,
                "rolled_back": False,
                "rollback_reason": None,
                "output": output,
            }

        rolled_back, reason = _classify_update_failure(output)
        return {
            "ok": False,
            "returncode": res.returncode,
            "rolled_back": rolled_back,
            "rollback_reason": reason,
            "output": output,
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "timeout": True,
            "rolled_back": False,
            "rollback_reason": "timeout",
            "error": f"Update script timed out after {UPDATE_TIMEOUT_SECONDS}s.",
        }
    except Exception as exc:
        return {
            "ok": False,
            "rolled_back": False,
            "rollback_reason": "exception",
            "error": str(exc),
        }


class DailyMaintenanceScheduler:
    """
    Automated Daily Maintenance & Update Engine:
      1. Hot-reloads YAML security rules
      2. Prunes old SQLite findings & auth logs past DB_RETENTION_DAYS (disk guard)
      3. Checks GitHub origin/main for code updates (and optionally auto-applies via scripts/daily_update.sh)
      4. Sends a 24-hour Executive Security Digest to Telegram
    """

    def __init__(self):
        self._task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._is_running: bool = False
        self.last_run_date: Optional[str] = None
        self.last_run_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self.last_update_check: Dict[str, Any] = {}
        self.last_prune_result: Dict[str, Any] = {}
        self.last_apply_result: Optional[Dict[str, Any]] = None
        self.reload_config()

    def reload_config(self) -> None:
        self.enabled: bool = (os.getenv("DAILY_UPDATE_ENABLED") or "true").strip().lower() == "true"
        self.run_hour: int = _env_int("DAILY_UPDATE_HOUR", 3, 0, 23)
        self.auto_pull: bool = (os.getenv("AUTO_PULL_DAILY_UPDATES") or "false").strip().lower() == "true"
        self.retention_days: int = _env_int("DB_RETENTION_DAYS", 30, 3, 365)

    def get_status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": self._is_running,
            "scheduled_hour": f"{self.run_hour:02d}:00",
            "auto_pull_enabled": self.auto_pull,
            "retention_days": self.retention_days,
            "last_run_at": self.last_run_at,
            "last_error": self.last_error,
            "last_update_check": self.last_update_check,
            "last_prune_result": self.last_prune_result,
            "last_apply_result": self.last_apply_result,
        }

    async def run_daily_cycle(self, trigger: str = "scheduled") -> Dict[str, Any]:
        if self._is_running:
            return {
                "ok": False,
                "skipped": True,
                "reason": "Daily maintenance cycle is already in progress.",
            }

        self._is_running = True
        errors: List[str] = []
        rules_info: Dict[str, Any] = {}
        prune_info: Dict[str, Any] = {}
        update_info: Dict[str, Any] = {"ok": False, "update_available": False}
        digest_res: Dict[str, Any] = {"sent": False}
        apply_res: Optional[Dict[str, Any]] = None

        try:
            event_bus.emit(
                event_type="daily_update_start",
                source="DailyScheduler",
                message=f"Starting Daily Update & Maintenance ({trigger})...",
                level="system",
            )

            # 1. Hot-reload YAML security rules (fault-isolated)
            try:
                rules_info = rule_engine.reload()
            except Exception as exc:
                errors.append(f"rules_reload: {exc}")
                rules_info = {"ok": False, "error": str(exc)}

            # 2. Prune old SQLite records to prevent VPS disk bloat (fault-isolated)
            try:
                prune_info = await asyncio.to_thread(prune_old_records, self.retention_days)
                self.last_prune_result = prune_info
            except Exception as exc:
                errors.append(f"db_prune: {exc}")
                prune_info = {"ok": False, "error": str(exc)}
                self.last_prune_result = prune_info

            # 3. Check GitHub origin/main for code updates (read-only, fault-isolated)
            try:
                update_info = await asyncio.to_thread(check_for_code_updates)
                self.last_update_check = update_info
            except Exception as exc:
                errors.append(f"update_check: {exc}")
                update_info = {"ok": False, "update_available": False, "error": str(exc)}
                self.last_update_check = update_info

            # 4. Collect 24-hour stats and send Daily Security Digest to Telegram (fault-isolated)
            try:
                stats = await asyncio.to_thread(get_daily_summary_stats)
                digest_res = await asyncio.to_thread(telegram_notifier.send_daily_digest, stats, update_info)
            except Exception as exc:
                errors.append(f"daily_digest: {exc}")
                digest_res = {"sent": False, "error": str(exc)}

            now = datetime.now()
            self.last_run_date = now.strftime("%Y-%m-%d")
            self.last_run_at = now.strftime("%Y-%m-%d %H:%M:%S")

            # 5. If AUTO_PULL_DAILY_UPDATES=true and new commits exist, apply safely with rollback guard
            if self.auto_pull and update_info.get("update_available"):
                if update_info.get("dirty_worktree"):
                    apply_res = {
                        "ok": False,
                        "skipped": True,
                        "rolled_back": False,
                        "reason": "dirty_worktree",
                        "error": "Skipped auto-pull because local working tree has uncommitted changes.",
                    }
                    event_bus.emit(
                        event_type="daily_update_skipped",
                        source="DailyScheduler",
                        message="Skipped auto-pull: local working tree has uncommitted changes.",
                        level="warn",
                    )
                else:
                    event_bus.emit(
                        event_type="daily_update_apply",
                        source="DailyScheduler",
                        message=f"Auto-pulling {update_info.get('commits_behind')} new commit(s) from origin/main...",
                        level="warn",
                    )
                    apply_res = await asyncio.to_thread(apply_code_update)
                    if not apply_res.get("ok"):
                        reason = apply_res.get("rollback_reason") or apply_res.get("error") or "unknown"
                        errors.append(f"auto_update_apply: {reason}")
                        event_bus.emit(
                            event_type="daily_update_rollback" if apply_res.get("rolled_back") else "daily_update_failed",
                            source="DailyScheduler",
                            message=(
                                f"Auto-update rolled back ({reason})."
                                if apply_res.get("rolled_back")
                                else f"Auto-update failed ({reason})."
                            ),
                            level="error",
                        )
                self.last_apply_result = apply_res

            self.last_error = "; ".join(errors) if errors else None

            summary_msg = (
                f"Daily maintenance complete: pruned {prune_info.get('findings_deleted', 0)} old reports, "
                f"{rules_info.get('rules_loaded', 0)} YAML rules active, "
                f"updates={'available (' + str(update_info.get('commits_behind', 0)) + ' commits)' if update_info.get('update_available') else 'up-to-date'}."
            )
            event_bus.emit(
                event_type="daily_update_done",
                source="DailyScheduler",
                message=summary_msg,
                level="warn" if errors else "success",
            )
            logger.info(f"[DailyScheduler] {summary_msg}")

            return {
                "ok": len(errors) == 0,
                "degraded": len(errors) > 0,
                "errors": errors,
                "ran_at": self.last_run_at,
                "rules": rules_info,
                "prune": prune_info,
                "update_check": update_info,
                "daily_digest": digest_res,
                "auto_update_apply": apply_res,
            }
        finally:
            self._is_running = False

    async def _loop(self) -> None:
        logger.info(f"[DailyScheduler] Started (daily run at {self.run_hour:02d}:00 server time).")
        stop_event = self._stop_event
        if stop_event is None:
            return
        while not stop_event.is_set():
            try:
                now = datetime.now()
                today = now.strftime("%Y-%m-%d")
                if self.enabled and now.hour == self.run_hour and self.last_run_date != today:
                    await self.run_daily_cycle(trigger="scheduled")
            except Exception as exc:
                self.last_error = str(exc)
                logger.error(f"[DailyScheduler] Error during daily cycle: {exc}")

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=60.0)
            except asyncio.TimeoutError:
                continue

    def start(self) -> None:
        if self._task and not self._task.done():
            return
        # Bind a fresh asyncio.Event to the currently active event loop
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._loop())

    def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task and not self._task.done():
            self._task.cancel()


daily_scheduler = DailyMaintenanceScheduler()

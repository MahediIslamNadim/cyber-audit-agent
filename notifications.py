import os
import html
import logging
from typing import Dict, Any
import httpx
from dotenv import load_dotenv
from event_bus import event_bus

load_dotenv()
logger = logging.getLogger(__name__)

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


class TelegramNotifier:
    """Sends instant Telegram Bot alerts for HIGH/MEDIUM findings, pending approvals, and daily digests."""

    def __init__(self):
        self.api_base = "https://api.telegram.org"

    @property
    def enabled(self) -> bool:
        return (
            os.getenv("TELEGRAM_ENABLED", "false").lower() == "true"
            and bool(os.getenv("TELEGRAM_BOT_TOKEN", "").strip())
            and bool(os.getenv("TELEGRAM_CHAT_ID", "").strip())
        )

    @property
    def min_severity(self) -> str:
        sev = os.getenv("TELEGRAM_MIN_SEVERITY", "MEDIUM").strip().upper()
        return sev if sev in SEVERITY_RANK else "MEDIUM"

    def _send_html(self, text: str) -> Dict[str, Any]:
        if not self.enabled:
            return {"sent": False, "reason": "Telegram is disabled or missing BOT_TOKEN/CHAT_ID in .env."}

        token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
        url = f"{self.api_base}/bot{token}/sendMessage"

        try:
            resp = httpx.post(
                url,
                json={
                    "chat_id": chat_id,
                    "text": text[:4000],
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                },
                timeout=12.0,
            )
            if resp.status_code == 200:
                return {"sent": True}
            err_msg = f"HTTP {resp.status_code}: {resp.text[:200]}"
            logger.error(f"[Telegram] Failed to send message: {err_msg}")
            return {"sent": False, "error": err_msg}
        except Exception as exc:
            logger.error(f"[Telegram] Exception: {exc}")
            return {"sent": False, "error": str(exc)}

    def send_finding_alert(
        self,
        cycle_num: int,
        severity: str,
        target: str,
        report: str,
    ) -> Dict[str, Any]:
        sev = (severity or "INFO").upper()
        if SEVERITY_RANK.get(sev, 0) < SEVERITY_RANK.get(self.min_severity, 2):
            return {"sent": False, "reason": f"Severity {sev} below threshold {self.min_severity}."}

        if not self.enabled:
            return {"sent": False, "reason": "Telegram disabled."}

        icon = "🚨" if sev == "HIGH" else "⚠️"
        snippet = html.escape((report or "").strip()[:1400])
        msg = (
            f"{icon} <b>Cybersecurity AI Alert — {html.escape(sev)}</b>\n"
            f"<b>Cycle:</b> #{cycle_num}\n"
            f"<b>Target:</b> <code>{html.escape(target)}</code>\n\n"
            f"<pre>{snippet}</pre>"
        )
        res = self._send_html(msg)
        event_bus.emit(
            event_type="telegram_alert",
            source="TelegramNotifier",
            message=(
                f"Sent {sev} alert for Cycle #{cycle_num} to Telegram."
                if res.get("sent")
                else f"Telegram alert failed: {res.get('error') or res.get('reason')}"
            ),
            level="success" if res.get("sent") else "warn",
        )
        return res

    def send_approval_request(
        self,
        action_id: int,
        action_type: str,
        target: str,
        reason: str,
        severity: str,
    ) -> Dict[str, Any]:
        if not self.enabled:
            return {"sent": False, "reason": "Telegram disabled."}

        msg = (
            f"🛡️ <b>Approval Required (Action #{action_id})</b>\n"
            f"<b>Severity:</b> {html.escape(severity)}\n"
            f"<b>Action:</b> <code>{html.escape(action_type)}</code>\n"
            f"<b>Target:</b> <code>{html.escape(target)}</code>\n"
            f"<b>Reason:</b> {html.escape(reason)}\n\n"
            f"Open your Web Dashboard to <b>Approve</b> or <b>Reject</b> this action."
        )
        return self._send_html(msg)

    def send_daily_digest(
        self,
        stats: Dict[str, Any],
        update_info: Dict[str, Any],
    ) -> Dict[str, Any]:
        if not self.enabled:
            return {"sent": False, "reason": "Telegram disabled."}

        update_line = (
            f"⬆️ <b>Code Update Available:</b> {update_info.get('commits_behind', 0)} new commit(s) "
            f"(<code>{html.escape(str(update_info.get('local_sha', '')))}</code> &rarr; "
            f"<code>{html.escape(str(update_info.get('remote_sha', '')))}</code>)"
            if update_info.get("update_available")
            else "✅ <b>Codebase:</b> Up to date"
        )

        msg = (
            f"📊 <b>Daily Cybersecurity SOC Digest</b>\n"
            f"<b>Audit Cycles (Last 24h):</b> {stats.get('cycles_24h', 0)}\n"
            f"<b>Open Issues:</b> {stats.get('open_issues', 0)} "
            f"(HIGH: {stats.get('open_high', 0)}, MEDIUM: {stats.get('open_medium', 0)})\n"
            f"<b>Pending HITL Actions:</b> {stats.get('pending_actions', 0)}\n"
            f"<b>Mastered Bug Patterns:</b> {stats.get('total_patterns', 0)}\n"
            f"{update_line}"
        )
        return self._send_html(msg)

    def send_test_message(self, username: str) -> Dict[str, Any]:
        msg = (
            f"✅ <b>Cybersecurity AI Agent — Test Alert</b>\n"
            f"Triggered by: <code>{html.escape(username)}</code>\n"
            f"Minimum Alert Severity: <b>{html.escape(self.min_severity)}</b>"
        )
        res = self._send_html(msg)
        event_bus.emit(
            event_type="telegram_alert",
            source="TelegramNotifier",
            message=(
                "Test Telegram notification sent successfully."
                if res.get("sent")
                else f"Test Telegram notification failed: {res.get('error') or res.get('reason')}"
            ),
            level="success" if res.get("sent") else "error",
        )
        return res


telegram_notifier = TelegramNotifier()

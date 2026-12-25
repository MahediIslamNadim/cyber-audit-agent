import os
import json
import logging
import urllib.request
import urllib.error
from typing import Dict, Any
from dotenv import load_dotenv
from event_bus import event_bus

load_dotenv()
logger = logging.getLogger(__name__)

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


class TelegramNotifier:
    """Sends instant Telegram alerts for HIGH/MEDIUM findings and pending human approvals."""

    def is_enabled(self) -> bool:
        enabled = os.getenv("TELEGRAM_ENABLED", "false").lower() == "true"
        token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
        return bool(
            enabled
            and token
            and chat_id
            and token != "your_telegram_bot_token_here"
            and chat_id != "your_telegram_chat_id_here"
        )

    def min_severity(self) -> str:
        val = os.getenv("TELEGRAM_MIN_SEVERITY", "MEDIUM").strip().upper()
        return val if val in SEVERITY_RANK else "MEDIUM"

    def send_message_sync(self, text: str) -> Dict[str, Any]:
        if not self.is_enabled():
            return {"sent": False, "reason": "Telegram notifications are disabled or not configured in .env"}

        token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
        url = f"https://api.telegram.org/bot{token}/sendMessage"

        payload = json.dumps(
            {
                "chat_id": chat_id,
                "text": text[:3900],
                "disable_web_page_preview": True,
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="ignore"))
                ok = bool(body.get("ok"))
                if ok:
                    event_bus.emit(
                        event_type="telegram_alert",
                        source="TelegramNotifier",
                        message="Telegram alert delivered successfully.",
                        level="success",
                    )
                return {"sent": ok, "response": body}
        except urllib.error.HTTPError as exc:
            err_msg = exc.read().decode("utf-8", errors="ignore")[:250]
            logger.error(f"[TelegramNotifier] HTTP {exc.code}: {err_msg}")
            event_bus.emit(
                event_type="telegram_alert",
                source="TelegramNotifier",
                message=f"Telegram HTTP {exc.code}: {err_msg}",
                level="error",
            )
            return {"sent": False, "error": f"HTTP {exc.code}: {err_msg}"}
        except Exception as exc:
            logger.error(f"[TelegramNotifier] Error: {exc}")
            event_bus.emit(
                event_type="telegram_alert",
                source="TelegramNotifier",
                message=f"Telegram send failed: {exc}",
                level="error",
            )
            return {"sent": False, "error": str(exc)}

    def notify_finding(
        self,
        iteration: int,
        severity: str,
        target: str,
        report: str,
        tools_used: str = "",
    ) -> Dict[str, Any]:
        sev = severity.upper()
        if SEVERITY_RANK.get(sev, 0) < SEVERITY_RANK.get(self.min_severity(), 2):
            return {"sent": False, "reason": f"Severity {sev} below threshold {self.min_severity()}"}

        dashboard_url = os.getenv("DASHBOARD_URL", "").strip()
        icon = "🚨" if sev == "HIGH" else "⚠️"
        snippet = (report or "").strip()[:1400]

        lines = [
            f"{icon} CYBER AUDIT ALERT [{sev}] — Cycle #{iteration}",
            f"Target: {target}",
        ]
        if tools_used:
            lines.append(f"Tools: {tools_used}")
        lines.append("")
        lines.append(snippet)
        if dashboard_url:
            lines.append("")
            lines.append(f"Dashboard: {dashboard_url}")

        return self.send_message_sync("\n".join(lines))

    def notify_pending_action(
        self,
        action_id: int,
        action_type: str,
        target: str,
        severity: str,
        reason: str,
    ) -> Dict[str, Any]:
        dashboard_url = os.getenv("DASHBOARD_URL", "").strip()
        lines = [
            f"🛡️ APPROVAL REQUIRED (#{action_id}) [{severity.upper()}]",
            f"Proposed Action: {action_type}",
            f"Target: {target}",
            f"Reason: {reason[:500]}",
            "",
            "Open the dashboard to APPROVE or REJECT this action.",
        ]
        if dashboard_url:
            lines.append(f"Dashboard: {dashboard_url}")
        return self.send_message_sync("\n".join(lines))

    def send_test_alert(self, username: str) -> Dict[str, Any]:
        return self.send_message_sync(
            f"✅ Test Alert from Cybersecurity Multi-Agent Audit Platform.\n"
            f"Triggered by admin: {username}\n"
            f"Minimum auto-alert severity: {self.min_severity()}"
        )


telegram_notifier = TelegramNotifier()

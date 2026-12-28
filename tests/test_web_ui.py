"""Tests for the upgraded enterprise SOC Web UI templates."""

from pathlib import Path
import re

from jinja2 import Environment, FileSystemLoader
import pytest

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


@pytest.fixture(scope="module")
def jinja_env() -> Environment:
    return Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)


def _extract_ids(html: str) -> set[str]:
    return set(re.findall(r'\bid="([^"]+)"', html))


def test_login_template_renders_and_preserves_contract(jinja_env: Environment) -> None:
    html = jinja_env.get_template("login.html").render()
    ids = _extract_ids(html)

    for required_id in ("loginForm", "username", "password", "submitBtn", "errorBox", "togglePasswordBtn"):
        assert required_id in ids, f"Missing ID in login.html: {required_id}"

    assert "/api/auth/login" in html
    assert "togglePasswordVisibility" in html
    assert "http://" not in html and "https://" not in html  # Zero external CDN dependency


def test_setup_template_renders_and_preserves_all_config_fields(jinja_env: Environment) -> None:
    html = jinja_env.get_template("setup.html").render(user={"username": "soc_admin"})
    ids = _extract_ids(html)

    assert "soc_admin" in html

    text_fields = [
        "LLM_PROVIDER",
        "LLM_FALLBACK_ORDER",
        "FREELLM_BASE_URL",
        "FREELLM_MODEL",
        "CUSTOM_LLM_URL",
        "CUSTOM_LLM_PROMPT_FIELD",
        "CUSTOM_LLM_SYSTEM_FIELD",
        "CUSTOM_LLM_RESPONSE_PATH",
        "CUSTOM_LLM_MODEL",
        "GEMINI_MODEL",
        "TARGET_AUDIT_DIR",
        "RULES_DIR",
        "LOOP_DELAY_SECONDS",
        "ERROR_RETRY_SECONDS",
        "MAX_TOOL_STEPS",
        "TELEGRAM_MIN_SEVERITY",
        "TELEGRAM_CHAT_ID",
        "WHITELISTED_IPS",
    ]
    bool_fields = [
        "FREELLM_NATIVE_TOOLS",
        "ENABLE_CODE_AUDIT",
        "ENABLE_SERVER_MONITOR",
        "ENABLE_THREAT_INTEL",
        "AUTO_INSTALL_TOOLS",
        "AUTO_START",
        "TELEGRAM_ENABLED",
    ]
    secret_fields = [
        "FREELLM_API_KEY",
        "CUSTOM_LLM_API_KEY",
        "GEMINI_API_KEY",
        "TELEGRAM_BOT_TOKEN",
        "ABUSEIPDB_API_KEY",
    ]

    for field in text_fields + bool_fields + secret_fields:
        assert field in ids, f"Missing config field ID in setup.html: {field}"

    for secret in secret_fields:
        assert f"badge_{secret}" in ids, f"Missing secret badge ID in setup.html: badge_{secret}"

    for form_id in ("setupForm", "pwForm", "toastBox", "activeChainLabel", "current_password", "new_password"):
        assert form_id in ids, f"Missing control ID in setup.html: {form_id}"

    for endpoint in ("/api/config", "/api/llm/test", "/api/notifications/test", "/api/auth/change-password", "/api/auth/logout"):
        assert endpoint in html


def test_index_template_renders_and_preserves_soc_dashboard_contract(jinja_env: Environment) -> None:
    html = jinja_env.get_template("index.html").render(user={"username": "soc_admin"})
    ids = _extract_ids(html)

    assert "soc_admin" in html

    required_ids = [
        "sidebar",
        "sidebarOverlay",
        "stateBadge",
        "wsBadge",
        "llmBadge",
        "userBadge",
        "setupBanner",
        "errorBox",
        "toastBox",
        "tgStatusPill",
        "activityText",
        "lastRunText",
        "openIssuesCount",
        "fpIssuesCount",
        "resolvedIssuesCount",
        "iterCount",
        "stateText",
        "rulesCount",
        "patternCount",
        "pendingActionsHeader",
        "actionsList",
        "copilotMessages",
        "copilotInput",
        "copilotSendBtn",
        "terminalBody",
        "scrollToggleBtn",
        "logSearchInput",
        "agentsGrid",
        "issueSearchInput",
        "issueSeverityFilter",
        "tab-all",
        "tab-open",
        "tab-false_positive",
        "tab-resolved",
        "issuesList",
        "rulesHeaderCount",
        "ruleFormCard",
        "ruleFormMsg",
        "customRuleForm",
        "rId",
        "rName",
        "rCategory",
        "rSeverity",
        "rTarget",
        "rExts",
        "rPatterns",
        "rDesc",
        "rRem",
        "rulesTableBody",
        "patternsList",
        "findingCount",
        "findingsList",
        "authLogsBody",
    ]

    for req_id in required_ids:
        assert req_id in ids, f"Missing dashboard ID in index.html: {req_id}"

    required_endpoints = [
        "/api/status",
        "/api/auth/logout",
        "/api/copilot/chat",
        "/api/llm/test",
        "/api/notifications/test",
        "/api/rules/reload",
        "/api/rules/create",
        "/api/export/sarif",
        "/api/export/json",
        "/ws/live",
    ]
    for endpoint in required_endpoints:
        assert endpoint in html, f"Missing endpoint reference in index.html: {endpoint}"

    # Verify zero external CDN script/stylesheet tags (offline/VPS-ready)
    assert not re.search(r"<(script|link)[^>]+https?://", html, re.IGNORECASE)

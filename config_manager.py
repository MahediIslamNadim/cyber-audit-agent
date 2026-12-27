import os
import logging
from pathlib import Path
from typing import Any, Dict, Set
from dotenv import load_dotenv

logger = logging.getLogger(__name__)

# Always anchor .env to the project root directory regardless of caller CWD
ENV_PATH = Path(__file__).resolve().parent / ".env"

SECRET_KEYS: Set[str] = {
    "FREELLM_API_KEY",
    "CUSTOM_LLM_API_KEY",
    "GEMINI_API_KEY",
    "TELEGRAM_BOT_TOKEN",
    "ABUSEIPDB_API_KEY",
}

ALLOWED_CONFIG_KEYS: Set[str] = {
    # LLM Router
    "LLM_PROVIDER",
    "LLM_FALLBACK_ORDER",
    "LLM_TIMEOUT_SECONDS",
    "FREELLM_BASE_URL",
    "FREELLM_API_KEY",
    "FREELLM_MODEL",
    "FREELLM_NATIVE_TOOLS",
    "CUSTOM_LLM_URL",
    "CUSTOM_LLM_API_KEY",
    "CUSTOM_LLM_AUTH_HEADER",
    "CUSTOM_LLM_AUTH_PREFIX",
    "CUSTOM_LLM_PROMPT_FIELD",
    "CUSTOM_LLM_SYSTEM_FIELD",
    "CUSTOM_LLM_MODEL",
    "CUSTOM_LLM_RESPONSE_PATH",
    "GEMINI_API_KEY",
    "GEMINI_MODEL",
    # Audit & Loop
    "TARGET_AUDIT_DIR",
    "AUTO_START",
    "LOOP_DELAY_SECONDS",
    "ERROR_RETRY_SECONDS",
    "MAX_TOOL_STEPS",
    "ENABLE_CODE_AUDIT",
    "ENABLE_SERVER_MONITOR",
    "ENABLE_THREAT_INTEL",
    "AUTO_INSTALL_TOOLS",
    "TOOL_EXEC_TIMEOUT",
    # Rules
    "RULES_DIR",
    # Telegram & Guardrails
    "TELEGRAM_ENABLED",
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
    "TELEGRAM_MIN_SEVERITY",
    "WHITELISTED_IPS",
    # Threat Intel
    "ABUSEIPDB_API_KEY",
    # Daily Update & Maintenance
    "DAILY_UPDATE_ENABLED",
    "DAILY_UPDATE_HOUR",
    "AUTO_PULL_DAILY_UPDATES",
    "DB_RETENTION_DAYS",
}

DEFAULTS: Dict[str, str] = {
    "LLM_PROVIDER": "freellmapi",
    "LLM_FALLBACK_ORDER": "freellmapi,custom_http,gemini",
    "LLM_TIMEOUT_SECONDS": "90",
    "FREELLM_BASE_URL": "",
    "FREELLM_API_KEY": "",
    "FREELLM_MODEL": "gpt-4o-mini",
    "FREELLM_NATIVE_TOOLS": "false",
    "CUSTOM_LLM_URL": "",
    "CUSTOM_LLM_API_KEY": "",
    "CUSTOM_LLM_AUTH_HEADER": "Authorization",
    "CUSTOM_LLM_AUTH_PREFIX": "Bearer",
    "CUSTOM_LLM_PROMPT_FIELD": "prompt",
    "CUSTOM_LLM_SYSTEM_FIELD": "system",
    "CUSTOM_LLM_MODEL": "",
    "CUSTOM_LLM_RESPONSE_PATH": "",
    "GEMINI_API_KEY": "",
    "GEMINI_MODEL": "gemini-2.5-flash",
    "TARGET_AUDIT_DIR": "./sample_code",
    "AUTO_START": "true",
    "LOOP_DELAY_SECONDS": "15",
    "ERROR_RETRY_SECONDS": "20",
    "MAX_TOOL_STEPS": "6",
    "ENABLE_CODE_AUDIT": "true",
    "ENABLE_SERVER_MONITOR": "true",
    "ENABLE_THREAT_INTEL": "true",
    "AUTO_INSTALL_TOOLS": "true",
    "TOOL_EXEC_TIMEOUT": "60",
    "RULES_DIR": "./rules",
    "TELEGRAM_ENABLED": "false",
    "TELEGRAM_BOT_TOKEN": "",
    "TELEGRAM_CHAT_ID": "",
    "TELEGRAM_MIN_SEVERITY": "MEDIUM",
    "WHITELISTED_IPS": "127.0.0.1,::1",
    "ABUSEIPDB_API_KEY": "",
    "DAILY_UPDATE_ENABLED": "true",
    "DAILY_UPDATE_HOUR": "3",
    "AUTO_PULL_DAILY_UPDATES": "false",
    "DB_RETENTION_DAYS": "30",
}


def _sanitize_env_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val if val is not None else "").replace("\r", "").replace("\n", "").strip()


def _mask_secret(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 8:
        return "********"
    return f"{val[:4]}...{val[-4:]}"


def get_safe_config() -> Dict[str, Any]:
    """Returns current config values for the Web Setup UI with secrets masked."""
    load_dotenv(ENV_PATH, override=False)
    config: Dict[str, Any] = {}
    secrets_set: Dict[str, bool] = {}
    secrets_preview: Dict[str, str] = {}

    for key in sorted(ALLOWED_CONFIG_KEYS):
        val = os.getenv(key, DEFAULTS.get(key, ""))
        if key in SECRET_KEYS:
            is_placeholder = val in ("", "your_gemini_api_key_here")
            secrets_set[key] = not is_placeholder
            secrets_preview[key] = "" if is_placeholder else _mask_secret(val)
            config[key] = ""
        else:
            config[key] = val

    return {
        "config": config,
        "secrets_set": secrets_set,
        "secrets_preview": secrets_preview,
        "env_file_exists": ENV_PATH.exists(),
    }


def _write_env_file(updates: Dict[str, str]) -> None:
    lines: list[str] = []
    if ENV_PATH.exists():
        lines = ENV_PATH.read_text(encoding="utf-8").splitlines()

    updated_keys: Set[str] = set()
    new_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            new_lines.append(line)
            continue
        k = line.split("=", 1)[0].strip()
        if k in updates:
            new_lines.append(f"{k}={updates[k]}")
            updated_keys.add(k)
        else:
            new_lines.append(line)

    missing_keys = [k for k in updates if k not in updated_keys]
    if missing_keys:
        if new_lines and new_lines[-1].strip() != "":
            new_lines.append("")
        for k in missing_keys:
            new_lines.append(f"{k}={updates[k]}")

    ENV_PATH.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    try:
        os.chmod(ENV_PATH, 0o600)
    except OSError:
        pass


def save_config_updates(raw_updates: Dict[str, Any]) -> Dict[str, Any]:
    clear_secrets = set(raw_updates.get("clear_secrets") or [])
    clean_updates: Dict[str, str] = {}

    for key, val in raw_updates.items():
        if key not in ALLOWED_CONFIG_KEYS:
            continue
        sanitized = _sanitize_env_value(val)
        if key in SECRET_KEYS:
            if key in clear_secrets:
                clean_updates[key] = ""
            elif sanitized:
                clean_updates[key] = sanitized
            continue
        clean_updates[key] = sanitized

    for num_key, min_val, max_val in (
        ("LOOP_DELAY_SECONDS", 2, 86400),
        ("ERROR_RETRY_SECONDS", 5, 3600),
        ("MAX_TOOL_STEPS", 1, 15),
        ("TOOL_EXEC_TIMEOUT", 10, 600),
        ("LLM_TIMEOUT_SECONDS", 10, 300),
        ("DAILY_UPDATE_HOUR", 0, 23),
        ("DB_RETENTION_DAYS", 3, 365),
    ):
        if num_key in clean_updates:
            try:
                parsed = int(float(clean_updates[num_key]))
                clean_updates[num_key] = str(max(min_val, min(parsed, max_val)))
            except ValueError as exc:
                raise ValueError(f"{num_key} must be a valid number.") from exc

    if not clean_updates:
        return {"updated_keys": [], "message": "No changes detected."}

    _write_env_file(clean_updates)
    for k, v in clean_updates.items():
        os.environ[k] = v

    logger.info(f"[ConfigManager] Saved and applied {len(clean_updates)} settings to .env")
    return {
        "updated_keys": sorted(clean_updates.keys()),
        "message": f"Saved {len(clean_updates)} settings and applied live without restart.",
    }

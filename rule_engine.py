import os
import re
import logging
from pathlib import Path
from typing import Any, Dict, List
import yaml
from event_bus import event_bus

logger = logging.getLogger(__name__)

VALID_SEVERITIES = {"HIGH", "MEDIUM", "LOW", "INFO"}
VALID_TARGETS = {"code", "log"}
SAFE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,60}\.(ya?ml)$")


class YAMLRuleEngine:
    """Loads, validates, hot-reloads, and executes custom YAML security rules."""

    def __init__(self, rules_dir: str | None = None):
        self.rules_dir = Path(rules_dir or os.getenv("RULES_DIR", "./rules")).resolve()
        self.rules: List[Dict[str, Any]] = []
        self.load_errors: List[str] = []
        self.reload()

    def reload(self) -> Dict[str, Any]:
        self.rules = []
        self.load_errors = []
        self.rules_dir.mkdir(parents=True, exist_ok=True)

        yaml_files = sorted(
            [p for p in self.rules_dir.glob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml")]
        )

        for yfile in yaml_files:
            try:
                raw = yaml.safe_load(yfile.read_text(encoding="utf-8"))
                if not raw:
                    continue
                rule_entries = raw.get("rules", []) if isinstance(raw, dict) else raw
                if not isinstance(rule_entries, list):
                    self.load_errors.append(f"{yfile.name}: top-level 'rules' must be a list.")
                    continue

                for idx, entry in enumerate(rule_entries, start=1):
                    if not isinstance(entry, dict):
                        continue
                    rule_id = str(entry.get("id", f"{yfile.stem.upper()}-{idx}")).strip()
                    name = str(entry.get("name", rule_id)).strip()
                    category = str(entry.get("category", "Custom")).strip()
                    severity = str(entry.get("severity", "MEDIUM")).strip().upper()
                    if severity not in VALID_SEVERITIES:
                        severity = "MEDIUM"
                    target_type = str(entry.get("target_type", "code")).strip().lower()
                    if target_type not in VALID_TARGETS:
                        target_type = "code"

                    enabled = bool(entry.get("enabled", True))
                    extensions = [str(e).lower() for e in (entry.get("extensions") or [])]
                    raw_patterns = entry.get("patterns") or []
                    if isinstance(raw_patterns, str):
                        raw_patterns = [raw_patterns]

                    compiled_patterns = []
                    for pat in raw_patterns:
                        pat_str = str(pat).strip()
                        if not pat_str:
                            continue
                        try:
                            compiled_patterns.append((pat_str, re.compile(pat_str, re.MULTILINE)))
                        except re.error as regex_err:
                            self.load_errors.append(f"{yfile.name} ({rule_id}): invalid regex '{pat_str}': {regex_err}")

                    if not compiled_patterns:
                        continue

                    self.rules.append(
                        {
                            "id": rule_id,
                            "name": name,
                            "category": category,
                            "severity": severity,
                            "target_type": target_type,
                            "extensions": extensions,
                            "enabled": enabled,
                            "patterns": [p[0] for p in compiled_patterns],
                            "_compiled": [p[1] for p in compiled_patterns],
                            "description": str(entry.get("description", "")).strip(),
                            "remediation": str(entry.get("remediation", "")).strip(),
                            "source_file": yfile.name,
                        }
                    )
            except Exception as exc:
                self.load_errors.append(f"{yfile.name}: {exc}")

        logger.info(f"[RuleEngine] Loaded {len(self.rules)} YAML rules from {self.rules_dir}")
        event_bus.emit(
            event_type="rules_reloaded",
            source="RuleEngine",
            message=f"Loaded {len(self.rules)} custom YAML security rules ({len(self.load_errors)} errors).",
            level="system" if not self.load_errors else "warn",
        )
        return {
            "rules_loaded": len(self.rules),
            "files_scanned": len(yaml_files),
            "errors": self.load_errors,
        }

    def list_rules_public(self) -> List[Dict[str, Any]]:
        return [
            {k: v for k, v in r.items() if k != "_compiled"}
            for r in self.rules
        ]

    def scan_code_content(self, relative_path: str, content: str) -> Dict[str, Any]:
        ext = Path(relative_path).suffix.lower()
        matches: List[Dict[str, Any]] = []
        rules_checked = 0

        for rule in self.rules:
            if not rule["enabled"] or rule["target_type"] != "code":
                continue
            exts = rule["extensions"]
            if exts and "*" not in exts and ext not in exts:
                continue

            rules_checked += 1
            for compiled in rule["_compiled"]:
                for m in compiled.finditer(content):
                    line_num = content[: m.start()].count("\n") + 1
                    snippet = content.splitlines()[line_num - 1].strip()[:140] if content else ""
                    matches.append(
                        {
                            "rule_id": rule["id"],
                            "rule_name": rule["name"],
                            "category": rule["category"],
                            "severity": rule["severity"],
                            "line": line_num,
                            "snippet": snippet,
                            "remediation": rule["remediation"],
                        }
                    )
                    if len(matches) >= 40:
                        break
                if len(matches) >= 40:
                    break

        return {
            "file": relative_path,
            "rules_checked": rules_checked,
            "match_count": len(matches),
            "matches": matches,
        }

    def scan_log_content(self, log_type: str, content: str) -> Dict[str, Any]:
        matches: List[Dict[str, Any]] = []
        rules_checked = 0

        for rule in self.rules:
            if not rule["enabled"] or rule["target_type"] != "log":
                continue

            rules_checked += 1
            hit_count = 0
            sample_line = ""
            for compiled in rule["_compiled"]:
                for m in compiled.finditer(content):
                    hit_count += 1
                    if not sample_line:
                        line_num = content[: m.start()].count("\n")
                        lines = content.splitlines()
                        if 0 <= line_num < len(lines):
                            sample_line = lines[line_num].strip()[:160]

            if hit_count > 0:
                matches.append(
                    {
                        "rule_id": rule["id"],
                        "rule_name": rule["name"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "occurrences": hit_count,
                        "sample": sample_line,
                        "remediation": rule["remediation"],
                    }
                )

        return {
            "log_type": log_type,
            "rules_checked": rules_checked,
            "match_count": len(matches),
            "matches": matches,
        }

    def add_rule(self, rule_data: Dict[str, Any], filename: str = "custom_rules.yaml") -> Dict[str, Any]:
        """Validates and appends a new custom rule into a YAML file in RULES_DIR, then hot-reloads."""
        clean_file = filename.strip()
        if not SAFE_FILENAME_RE.match(clean_file):
            raise ValueError("Invalid filename. Use alphanumeric characters ending in .yaml or .yml")

        rule_id = str(rule_data.get("id", "")).strip()
        name = str(rule_data.get("name", "")).strip()
        patterns = rule_data.get("patterns") or []
        if isinstance(patterns, str):
            patterns = [p.strip() for p in patterns.splitlines() if p.strip()]

        if not rule_id or not name or not patterns:
            raise ValueError("Fields 'id', 'name', and at least one regex 'pattern' are required.")

        # Validate all regex patterns before saving
        for pat in patterns:
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"Invalid regex '{pat}': {exc}") from exc

        severity = str(rule_data.get("severity", "MEDIUM")).strip().upper()
        if severity not in VALID_SEVERITIES:
            severity = "MEDIUM"
        target_type = str(rule_data.get("target_type", "code")).strip().lower()
        if target_type not in VALID_TARGETS:
            target_type = "code"

        exts = rule_data.get("extensions") or []
        if isinstance(exts, str):
            exts = [e.strip().lower() for e in exts.split(",") if e.strip()]

        new_entry = {
            "id": rule_id,
            "name": name,
            "category": str(rule_data.get("category", "Custom")).strip() or "Custom",
            "severity": severity,
            "target_type": target_type,
            "extensions": exts,
            "enabled": True,
            "patterns": patterns,
            "description": str(rule_data.get("description", "")).strip(),
            "remediation": str(rule_data.get("remediation", "")).strip(),
        }

        target_path = (self.rules_dir / clean_file).resolve()
        if not str(target_path).startswith(str(self.rules_dir)):
            raise ValueError("Access denied: path outside RULES_DIR.")

        existing_doc: Dict[str, Any] = {"rules": []}
        if target_path.exists():
            loaded = yaml.safe_load(target_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("rules"), list):
                existing_doc = loaded

        # Replace existing rule with same ID or append new
        existing_doc["rules"] = [r for r in existing_doc["rules"] if str(r.get("id")) != rule_id]
        existing_doc["rules"].append(new_entry)

        target_path.write_text(
            yaml.safe_dump(existing_doc, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        reload_info = self.reload()
        return {"saved_to": clean_file, "rule": new_entry, **reload_info}


rule_engine = YAMLRuleEngine()

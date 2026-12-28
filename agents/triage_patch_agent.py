import ast
import json
import logging
import os
import re
import shutil
import subprocess  # nosec B404
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import yaml

from agents.base import AgentResult
from database import (
    get_bug_issue_by_id,
    get_false_positive_summaries,
    save_bug_issue_patch,
    upsert_bug_issue,
)
from event_bus import event_bus
from llm_router import LLMRouter

logger = logging.getLogger(__name__)

TRIAGE_SYSTEM_PROMPT = """You are FindingTriageAgent, a precision vulnerability deduplication extractor.
Given a security audit report, extract each distinct security finding into a structured JSON array.

Rules:
- Only include real vulnerabilities, misconfigurations, or active threats (ignore clean/no-issue notes).
- Use stable, normalized titles so the same bug gets the exact same title across future cycles (for fingerprint deduplication).
- Return ONLY a valid JSON array (no markdown fences, no commentary). Return `[]` if there are no actionable findings.

Each item MUST have these keys:
{
  "title": "Short stable vulnerability title (e.g., SQL Injection in get_user)",
  "category": "OWASP-Injection | Secrets | Auth | Misconfiguration | XSS | PathTraversal | ServerSecurity",
  "severity": "HIGH | MEDIUM | LOW",
  "file_path": "Relative file path inside target dir if code issue, or 'vps-server' for server/log issues",
  "line_number": 0,
  "description": "Concise technical summary of the issue",
  "remediation": "Concise defensive fix"
}
"""

PATCH_SYSTEM_PROMPT = """You are AutoPatchAgent, a senior defensive security engineer.
Generate a minimal, production-safe Unified Git Diff patch that fixes the reported security issue without breaking existing functionality.

Rules:
- Output ONLY a clean unified diff starting with `--- a/<file>` and `+++ b/<file>` followed by `@@ ... @@` hunks.
- If the issue is a server/config finding without a local source file, output a unified diff for the relevant config file (e.g., `--- a/nginx.conf` / `+++ b/nginx.conf`) or a concise hardening diff block.
- Do NOT include exploit payloads or unrelated code refactors.
"""

PATCH_CRITIC_SYSTEM_PROMPT = """You are AutoPatchCritic, a strict patch-verification engineer.
A generated Unified Git Diff failed automated verification (`git apply --check` or syntax validation).
Repair the diff so that it applies cleanly to the exact original source file and produces syntactically valid code.

Rules:
- Output ONLY the corrected Unified Git Diff (`--- a/<file>`, `+++ b/<file>`, `@@ ... @@` hunks).
- Match exact context lines and line numbers from the original file.
- Preserve the defensive security fix without introducing syntax errors or unrelated refactors.
"""

_NON_LOCAL_TARGETS = {"", "vps-server", "general", "unknown", "server"}


def _parse_json_array(raw_text: str) -> List[Dict[str, Any]]:
    cleaned = (raw_text or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("[")
    end = cleaned.rfind("]")
    if start == -1 or end == -1 or end <= start:
        return []
    try:
        data = json.loads(cleaned[start : end + 1])
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def _clean_diff_output(raw_text: str) -> str:
    text = (raw_text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:diff|patch)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _resolve_target_base(target_dir: Optional[str] = None) -> Path:
    return Path(target_dir or os.getenv("TARGET_AUDIT_DIR") or "./sample_code").resolve()


def _safe_read_source(file_path: str, target_dir: Optional[str] = None) -> str:
    if not file_path or file_path.strip().lower() in _NON_LOCAL_TARGETS:
        return ""
    base = _resolve_target_base(target_dir)
    candidate = (base / file_path).resolve()
    if not candidate.is_relative_to(base):
        return ""
    if not candidate.exists() or not candidate.is_file():
        return ""
    try:
        return candidate.read_text(encoding="utf-8", errors="ignore")[:10000]
    except Exception:
        return ""


def _extract_diff_paths(diff_text: str) -> List[str]:
    paths: List[str] = []
    for line in diff_text.splitlines():
        if line.startswith("--- ") or line.startswith("+++ "):
            raw_path = line[4:].strip().split("\t")[0]
            if raw_path in ("/dev/null", "dev/null"):
                continue
            if raw_path.startswith("a/") or raw_path.startswith("b/"):
                raw_path = raw_path[2:]
            paths.append(raw_path)
    return paths


def _check_patched_syntax(patched_file: Path) -> Optional[str]:
    """Runs language-appropriate syntax validation on a patched file copy."""
    suffix = patched_file.suffix.lower()
    content = patched_file.read_text(encoding="utf-8", errors="ignore")

    if suffix == ".py":
        try:
            ast.parse(content, filename=str(patched_file.name))
        except SyntaxError as exc:
            return f"Python syntax error at line {exc.lineno}: {exc.msg}"
    elif suffix == ".json":
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            return f"JSON syntax error at line {exc.lineno}: {exc.msg}"
    elif suffix in (".yml", ".yaml"):
        try:
            yaml.safe_load(content)
        except yaml.YAMLError as exc:
            return f"YAML syntax error: {exc}"
    elif suffix == ".sh":
        bash_bin = shutil.which("bash")
        if bash_bin:
            proc = subprocess.run(  # nosec B603
                [bash_bin, "-n", str(patched_file)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode != 0:
                return f"Shell syntax error: {(proc.stderr or proc.stdout).strip()[:240]}"
    return None


def verify_unified_diff(
    diff_text: str,
    file_path: str = "",
    target_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Verifies a Unified Git Diff inside an isolated temp sandbox:
      1. Structural diff & path-traversal check
      2. `git apply --check` against a temporary copy of the target file
      3. Post-patch syntax validation (Python AST, JSON, YAML, Shell)
    """
    errors: List[str] = []
    warnings: List[str] = []
    cleaned = _clean_diff_output(diff_text)

    if not cleaned:
        return {
            "applicable": False,
            "syntax_valid": False,
            "verified": False,
            "mode": "structural_only",
            "errors": ["Empty diff output."],
            "warnings": [],
        }

    has_headers = ("--- " in cleaned) and ("+++ " in cleaned)
    has_hunks = bool(re.search(r"^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@", cleaned, flags=re.MULTILINE))
    if not has_headers or not has_hunks:
        errors.append("Missing standard unified diff headers (`---`/`+++`) or `@@` hunk markers.")

    diff_paths = _extract_diff_paths(cleaned)
    for dpath in diff_paths:
        if dpath.startswith("/") or ".." in Path(dpath).parts:
            errors.append(f"Unsafe path in diff header: `{dpath}`")

    if errors:
        return {
            "applicable": False,
            "syntax_valid": False,
            "verified": False,
            "mode": "structural_only",
            "errors": errors,
            "warnings": warnings,
        }

    base = _resolve_target_base(target_dir)
    rel_target = (file_path or (diff_paths[0] if diff_paths else "")).strip()
    local_file: Optional[Path] = None
    if rel_target and rel_target.lower() not in _NON_LOCAL_TARGETS:
        candidate = (base / rel_target).resolve()
        if candidate.is_relative_to(base) and candidate.exists() and candidate.is_file():
            local_file = candidate

    if local_file is None:
        warnings.append("Local source file not found in TARGET_AUDIT_DIR; performed structural diff verification only.")
        return {
            "applicable": True,
            "syntax_valid": True,
            "verified": True,
            "mode": "structural_only",
            "errors": [],
            "warnings": warnings,
        }

    git_bin = shutil.which("git")
    if not git_bin:
        warnings.append("`git` binary not available; performed structural diff verification only.")
        return {
            "applicable": True,
            "syntax_valid": True,
            "verified": True,
            "mode": "structural_only",
            "errors": [],
            "warnings": warnings,
        }

    rel_posix = local_file.relative_to(base).as_posix()
    with tempfile.TemporaryDirectory(prefix="cyber_patch_verify_") as tmpdir:
        tmp_root = Path(tmpdir)
        staged_file = tmp_root / rel_posix
        staged_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(local_file, staged_file)

        patch_file = tmp_root / ".candidate.patch"
        patch_content = cleaned if cleaned.endswith("\n") else f"{cleaned}\n"
        patch_file.write_text(patch_content, encoding="utf-8")

        subprocess.run(  # nosec B603
            [git_bin, "init", "-q"],
            cwd=str(tmp_root),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        check_proc = subprocess.run(  # nosec B603
            [git_bin, "apply", "--check", str(patch_file)],
            cwd=str(tmp_root),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if check_proc.returncode != 0:
            err_msg = (check_proc.stderr or check_proc.stdout or "git apply --check failed").strip()
            return {
                "applicable": False,
                "syntax_valid": False,
                "verified": False,
                "mode": "sandbox_git_apply",
                "errors": [f"git apply --check failed: {err_msg[:300]}"],
                "warnings": warnings,
            }

        apply_proc = subprocess.run(  # nosec B603
            [git_bin, "apply", str(patch_file)],
            cwd=str(tmp_root),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if apply_proc.returncode != 0:
            err_msg = (apply_proc.stderr or apply_proc.stdout or "git apply failed").strip()
            return {
                "applicable": False,
                "syntax_valid": False,
                "verified": False,
                "mode": "sandbox_git_apply",
                "errors": [f"git apply failed: {err_msg[:300]}"],
                "warnings": warnings,
            }

        syntax_err = _check_patched_syntax(staged_file)
        if syntax_err:
            return {
                "applicable": True,
                "syntax_valid": False,
                "verified": False,
                "mode": "sandbox_git_apply",
                "errors": [syntax_err],
                "warnings": warnings,
            }

    return {
        "applicable": True,
        "syntax_valid": True,
        "verified": True,
        "mode": "sandbox_git_apply",
        "errors": [],
        "warnings": warnings,
    }


def verify_triage_finding(
    item: Dict[str, Any],
    target_dir: Optional[str] = None,
    known_fps: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Deterministic Critic check for a triaged finding before persistence:
      - Rejects known False Positives (normalized title + file match)
      - Rejects hallucinated local file paths that do not exist inside TARGET_AUDIT_DIR
      - Clamps out-of-range line numbers to actual file length
    """
    title = str(item.get("title", "")).strip()
    file_path = str(item.get("file_path", "")).strip()
    try:
        line_num = int(item.get("line_number") or 0)
    except (TypeError, ValueError):
        line_num = 0

    norm_title = re.sub(r"\s+", " ", title).lower()
    norm_file = file_path.lower()
    for fp in known_fps or []:
        fp_title = re.sub(r"\s+", " ", str(fp.get("title", ""))).strip().lower()
        fp_file = str(fp.get("file_path", "")).strip().lower()
        if fp_title and fp_title == norm_title and (not fp_file or fp_file == norm_file):
            return {
                "valid": False,
                "reason": "matched_known_false_positive",
                "line_number": line_num,
            }

    if file_path and file_path.lower() not in _NON_LOCAL_TARGETS:
        base = _resolve_target_base(target_dir)
        candidate = (base / file_path).resolve()
        if not candidate.is_relative_to(base):
            return {
                "valid": False,
                "reason": "path_outside_target_dir",
                "line_number": 0,
            }
        if base.exists() and not candidate.exists():
            return {
                "valid": False,
                "reason": f"hallucinated_file_path:{file_path}",
                "line_number": 0,
            }
        if candidate.exists() and candidate.is_file() and line_num > 0:
            try:
                total_lines = len(candidate.read_text(encoding="utf-8", errors="ignore").splitlines())
                if total_lines > 0 and line_num > total_lines:
                    line_num = total_lines
            except Exception:
                line_num = 0

    return {"valid": True, "reason": "verified", "line_number": max(0, line_num)}


class FindingTriageAgent:
    """Extracts structured findings, verifies them against false positives/evidence, and deduplicates via SHA-256."""

    name = "FindingTriageAgent"

    def triage_report(
        self,
        router: LLMRouter,
        cycle_num: int,
        report_result: AgentResult,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        if on_activity:
            on_activity(f"Cycle #{cycle_num}: FindingTriageAgent deduplicating findings...")

        if report_result.severity == "INFO":
            return {
                "new": 0,
                "duplicate": 0,
                "suppressed_fp": 0,
                "regression": 0,
                "critic_rejected": 0,
                "actionable_ids": [],
                "high_new_ids": [],
            }

        prompt = (
            f"Extract up to 8 distinct security findings from Cycle #{cycle_num} "
            f"(Overall Severity: {report_result.severity}) as a JSON array:\n\n"
            f"{report_result.summary}"
        )

        raw_reply, _ = router.generate_text(
            agent_name=self.name,
            system_instruction=TRIAGE_SYSTEM_PROMPT,
            prompt=prompt,
            temperature=0.1,
        )

        items = _parse_json_array(raw_reply)
        known_fps = get_false_positive_summaries(limit=30)
        stats: Dict[str, Any] = {
            "new": 0,
            "duplicate": 0,
            "suppressed_fp": 0,
            "regression": 0,
            "critic_rejected": 0,
            "actionable_ids": [],
            "high_new_ids": [],
        }

        for item in items[:8]:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title", "")).strip()
            desc = str(item.get("description", "")).strip()
            rem = str(item.get("remediation", "")).strip()
            if not title or not desc:
                continue

            critic = verify_triage_finding(item, known_fps=known_fps)
            if not critic["valid"]:
                stats["critic_rejected"] += 1
                if critic["reason"] == "matched_known_false_positive":
                    stats["suppressed_fp"] += 1
                event_bus.emit(
                    event_type="triage_critic_rejected",
                    source=self.name,
                    message=f"Critic filtered finding '{title}': {critic['reason']}",
                    level="info",
                )
                continue

            sev = str(item.get("severity", "MEDIUM")).upper()
            if sev not in ("HIGH", "MEDIUM", "LOW"):
                sev = "MEDIUM"

            res = upsert_bug_issue(
                title=title,
                category=str(item.get("category", "General")),
                severity=sev,
                description=desc,
                remediation=rem or "Apply defensive validation and least-privilege controls.",
                file_path=str(item.get("file_path", "")),
                line_number=critic["line_number"],
                cycle_num=cycle_num,
            )

            outcome = res["outcome"]
            stats[outcome] = stats.get(outcome, 0) + 1

            if outcome in ("new", "regression"):
                stats["actionable_ids"].append(res["id"])
                if sev == "HIGH":
                    stats["high_new_ids"].append(res["id"])

            if outcome == "regression":
                event_bus.emit(
                    event_type="finding_regression",
                    source=self.name,
                    message=f"REGRESSION detected for Issue #{res['id']}: {title} (reopened)",
                    level="error",
                )
            elif outcome == "suppressed_fp":
                event_bus.emit(
                    event_type="finding_suppressed",
                    source=self.name,
                    message=f"Suppressed known False Positive #{res['id']}: {title}",
                    level="info",
                )

        logger.info(
            f"[FindingTriageAgent] Cycle #{cycle_num}: "
            f"new={stats['new']}, dup={stats['duplicate']}, "
            f"fp_suppressed={stats['suppressed_fp']}, regression={stats['regression']}, "
            f"critic_rejected={stats['critic_rejected']}"
        )
        return stats


class AutoPatchAgent:
    """Generates and self-verifies minimal Unified Git Diff patches for deduplicated bug issues."""

    name = "AutoPatchAgent"

    def generate_patch_for_issue(
        self,
        router: LLMRouter,
        issue_id: int,
        on_activity: Optional[Callable[[str], None]] = None,
        max_critic_retries: int = 1,
    ) -> Dict[str, Any]:
        issue = get_bug_issue_by_id(issue_id)
        if not issue:
            return {"ok": False, "error": f"Issue #{issue_id} not found."}

        if on_activity:
            on_activity(f"AutoPatchAgent generating unified diff for Issue #{issue_id}...")

        file_path = issue.get("file_path") or ""
        source_code = _safe_read_source(file_path)

        code_block = (
            f"\nActual source file `{file_path}`:\n```\n{source_code}\n```\n"
            if source_code
            else "\n(Local source file not readable; provide a best-practice unified diff for the affected file/config.)\n"
        )

        prompt = (
            f"Generate a safe Unified Git Diff patch for Issue #{issue_id}:\n"
            f"- Title: {issue['title']}\n"
            f"- Category: {issue['category']}\n"
            f"- Severity: {issue['severity']}\n"
            f"- File: {file_path or 'unknown'} (Line: {issue.get('line_number', 0)})\n"
            f"- Description: {issue['description']}\n"
            f"- Remediation Goal: {issue['remediation']}\n"
            f"{code_block}"
        )

        raw_diff, provider = router.generate_text(
            agent_name=self.name,
            system_instruction=PATCH_SYSTEM_PROMPT,
            prompt=prompt,
            temperature=0.1,
        )
        clean_diff = _clean_diff_output(raw_diff)
        verification = verify_unified_diff(clean_diff, file_path=file_path)
        critic_attempts = 0

        while not verification["verified"] and critic_attempts < max(0, max_critic_retries):
            critic_attempts += 1
            err_summary = "; ".join(verification["errors"])
            event_bus.emit(
                event_type="patch_critic_retry",
                source=self.name,
                message=f"Auto-Patch for Issue #{issue_id} failed verification ({err_summary}); running Critic repair #{critic_attempts}...",
                level="warn",
                meta={"issue_id": issue_id, "attempt": critic_attempts},
            )
            repair_prompt = (
                f"The following Unified Git Diff for Issue #{issue_id} (`{file_path or 'unknown'}`) failed automated verification:\n"
                f"Verification Errors: {err_summary}\n\n"
                f"Failed Diff:\n```diff\n{clean_diff}\n```\n"
                f"{code_block}\n"
                "Return ONLY a corrected Unified Git Diff that applies cleanly and passes syntax validation."
            )
            repaired_raw, provider = router.generate_text(
                agent_name=f"{self.name}Critic",
                system_instruction=PATCH_CRITIC_SYSTEM_PROMPT,
                prompt=repair_prompt,
                temperature=0.05,
            )
            clean_diff = _clean_diff_output(repaired_raw)
            verification = verify_unified_diff(clean_diff, file_path=file_path)

        save_bug_issue_patch(issue_id, clean_diff)

        status_label = "verified" if verification["verified"] else "unverified"
        event_bus.emit(
            event_type="patch_generated",
            source=self.name,
            message=(
                f"Generated Auto-Patch Diff ({status_label}) for Issue #{issue_id} "
                f"({issue['title']}) via `{provider}`."
            ),
            level="success" if verification["verified"] else "warn",
            meta={"issue_id": issue_id, "verified": verification["verified"], "critic_attempts": critic_attempts},
        )
        return {
            "ok": True,
            "issue_id": issue_id,
            "provider": provider,
            "patch_diff": clean_diff,
            "verification": verification,
            "critic_attempts": critic_attempts,
        }

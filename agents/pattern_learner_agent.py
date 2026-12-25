import re
import json
import logging
from typing import Callable, Optional, Dict, Any, List
from google import genai
from google.genai import types
from database import upsert_pattern
from agents.base import BaseAgent, AgentResult

logger = logging.getLogger(__name__)

PATTERN_LEARNER_SYSTEM_PROMPT = """You are PatternLearnerAgent, the defensive knowledge-base builder for a Cybersecurity Audit Platform.
Given a security audit report, extract reusable, generalized defensive bug patterns so future audits can detect the same class of vulnerability faster.

Rules:
- Only extract genuine, actionable defensive bug/misconfiguration patterns (ignore clean/no-issue reports).
- Never include exploit payloads; focus strictly on static detection signatures and safe defensive remediations.
- Return ONLY a valid JSON array (no markdown fences, no commentary). Return `[]` if no real bug pattern was found.

Each item in the JSON array MUST have these exact keys:
{
  "pattern_name": "Short generalized name (e.g., Unparameterized SQL Query)",
  "category": "OWASP-Injection | Secrets | Auth | Misconfiguration | XSS | PathTraversal | ServerSecurity",
  "severity": "HIGH | MEDIUM | LOW",
  "language": "python | javascript | php | nginx | linux | any",
  "regex_signature": "Optional safe Python regex to detect this code anti-pattern, or empty string if not regex-detectable",
  "description": "Concise explanation of the vulnerable pattern to look for in future audits",
  "remediation": "Concise defensive fix recommendation"
}
"""


class PatternLearnerAgent(BaseAgent):
    """Learns and reinforces reusable defensive bug patterns from audit reports."""

    def __init__(self, model_name: str = "gemini-2.5-flash"):
        super().__init__(
            name="PatternLearnerAgent",
            system_instruction=PATTERN_LEARNER_SYSTEM_PROMPT,
            tools=[],
            model_name=model_name,
            max_tool_steps=1,
            temperature=0.1,
        )

    @staticmethod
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

    @staticmethod
    def _validate_regex(pattern: str) -> str:
        sig = (pattern or "").strip()
        if not sig or len(sig) > 250:
            return ""
        try:
            re.compile(sig)
            return sig
        except re.error:
            return ""

    def learn_from_report(
        self,
        client: genai.Client,
        cycle_num: int,
        report_result: AgentResult,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        if on_activity:
            on_activity(f"Cycle #{cycle_num}: PatternLearnerAgent extracting bug patterns...")

        # Skip extraction if the report is purely INFO with no real weakness
        if report_result.severity == "INFO":
            return {"new_patterns": 0, "reinforced_patterns": 0, "patterns": []}

        prompt = (
            f"Analyze the following Cycle #{cycle_num} security audit report (Severity: {report_result.severity}) "
            f"and extract up to 3 generalized defensive bug patterns as a JSON array:\n\n"
            f"{report_result.summary}"
        )

        response = client.models.generate_content(
            model=self.model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=self.system_instruction,
                temperature=self.temperature,
            ),
        )

        extracted = self._parse_json_array(response.text or "")
        new_count = 0
        reinforced_count = 0
        saved_names: List[str] = []

        for item in extracted[:3]:
            if not isinstance(item, dict):
                continue
            name = str(item.get("pattern_name", "")).strip()
            desc = str(item.get("description", "")).strip()
            rem = str(item.get("remediation", "")).strip()
            if not name or not desc or not rem:
                continue

            sev = str(item.get("severity", "LOW")).upper()
            if sev not in ("HIGH", "MEDIUM", "LOW"):
                sev = "LOW"

            valid_regex = self._validate_regex(str(item.get("regex_signature", "")))
            is_new = upsert_pattern(
                pattern_name=name,
                category=str(item.get("category", "General")),
                severity=sev,
                language=str(item.get("language", "any")),
                regex_signature=valid_regex,
                description=desc,
                remediation=rem,
            )
            saved_names.append(name)
            if is_new:
                new_count += 1
            else:
                reinforced_count += 1

        logger.info(
            f"[PatternLearnerAgent] Cycle #{cycle_num}: {new_count} new, {reinforced_count} reinforced patterns."
        )
        return {
            "new_patterns": new_count,
            "reinforced_patterns": reinforced_count,
            "patterns": saved_names,
        }

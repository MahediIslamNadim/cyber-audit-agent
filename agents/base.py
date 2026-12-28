import time
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple, Type, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from llm_router import LLMRouter

SeverityLevel = Literal["INFO", "LOW", "MEDIUM", "HIGH"]
SEVERITY_RANK: Dict[str, int] = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}

TModel = TypeVar("TModel", bound=BaseModel)


class StructuredFinding(BaseModel):
    """Strict Pydantic schema for individual security findings."""

    model_config = ConfigDict(extra="ignore")

    title: str = Field(..., min_length=1, max_length=200)
    severity: SeverityLevel = "INFO"
    file_path: Optional[str] = None
    line_number: Optional[int] = Field(default=None, ge=1)
    evidence: str = Field(default="", max_length=2000)
    recommendation: str = Field(default="", max_length=2000)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().upper()
        return value


class StructuredAgentReport(BaseModel):
    """Strict Pydantic schema for structured multi-finding agent reports."""

    model_config = ConfigDict(extra="ignore")

    severity: SeverityLevel = "INFO"
    summary: str = Field(..., min_length=1)
    findings: List[StructuredFinding] = Field(default_factory=list)

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().upper()
        return value


class AgentResult(BaseModel):
    """Validated result container returned by every security agent."""

    model_config = ConfigDict(extra="ignore")

    agent_name: str = Field(..., min_length=1)
    severity: SeverityLevel = "INFO"
    summary: str = ""
    tools_used: List[str] = Field(default_factory=list)
    provider_used: str = ""
    error: Optional[str] = None
    latency_ms: Optional[float] = Field(default=None, ge=0.0)
    structured_data: Optional[Dict[str, Any]] = None

    @field_validator("agent_name")
    @classmethod
    def _strip_agent_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("agent_name must not be blank")
        return cleaned

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().upper()
        return value


def extract_severity(text: str) -> SeverityLevel:
    upper = (text or "").upper()
    for level in ("HIGH", "MEDIUM", "LOW"):
        if (
            f"SEVERITY: {level}" in upper
            or f"SEVERITY ({level})" in upper
            or f"**{level}**" in upper
        ):
            return level
    return "INFO"


class BaseAgent:
    """Reusable multi-provider tool-calling base class powered by LLMRouter."""

    def __init__(
        self,
        name: str,
        system_instruction: str,
        tools: List[Callable],
        max_tool_steps: int = 6,
        temperature: float = 0.2,
    ):
        self.name = name
        self.system_instruction = system_instruction
        self.tools = tools
        self.max_tool_steps = max_tool_steps
        self.temperature = temperature

    def run_sync(
        self,
        router: LLMRouter,
        prompt: str,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        start_ts = time.monotonic()
        final_text, tools_called, provider_used = router.run_tool_loop(
            agent_name=self.name,
            system_instruction=self.system_instruction,
            prompt=prompt,
            tools=self.tools,
            max_tool_steps=self.max_tool_steps,
            temperature=self.temperature,
            on_activity=on_activity,
        )
        elapsed_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
        severity = extract_severity(final_text)
        return AgentResult(
            agent_name=self.name,
            severity=severity,
            summary=final_text,
            tools_used=tools_called,
            provider_used=provider_used,
            latency_ms=elapsed_ms,
        )

    def run_structured(
        self,
        router: LLMRouter,
        prompt: str,
        schema: Type[TModel],
        max_repair_attempts: int = 1,
    ) -> Tuple[TModel, AgentResult]:
        """Runs the agent with strict Pydantic schema validation and returns both model and AgentResult."""
        start_ts = time.monotonic()
        validated, provider_used = router.generate_structured(
            agent_name=self.name,
            system_instruction=self.system_instruction,
            prompt=prompt,
            schema=schema,
            temperature=self.temperature,
            max_repair_attempts=max_repair_attempts,
        )
        elapsed_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
        dumped = validated.model_dump()
        raw_severity = dumped.get("severity", "INFO")
        severity: SeverityLevel = (
            raw_severity if raw_severity in SEVERITY_RANK else extract_severity(str(dumped.get("summary", "")))
        )
        summary = str(dumped.get("summary") or validated.model_dump_json())
        result = AgentResult(
            agent_name=self.name,
            severity=severity,
            summary=summary,
            tools_used=[],
            provider_used=provider_used,
            latency_ms=elapsed_ms,
            structured_data=dumped,
        )
        return validated, result

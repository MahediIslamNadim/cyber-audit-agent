from dataclasses import dataclass, field
from typing import Callable, List, Optional
from llm_router import LLMRouter

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


@dataclass
class AgentResult:
    agent_name: str
    severity: str
    summary: str
    tools_used: List[str] = field(default_factory=list)
    provider_used: str = ""
    error: Optional[str] = None


def extract_severity(text: str) -> str:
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
        final_text, tools_called, provider_used = router.run_tool_loop(
            agent_name=self.name,
            system_instruction=self.system_instruction,
            prompt=prompt,
            tools=self.tools,
            max_tool_steps=self.max_tool_steps,
            temperature=self.temperature,
            on_activity=on_activity,
        )
        severity = extract_severity(final_text)
        return AgentResult(
            agent_name=self.name,
            severity=severity,
            summary=final_text,
            tools_used=tools_called,
            provider_used=provider_used,
        )

import json
import logging
from dataclasses import dataclass, field
from typing import Callable, List, Optional
from google import genai
from google.genai import types

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


@dataclass
class AgentResult:
    agent_name: str
    severity: str
    summary: str
    tools_used: List[str] = field(default_factory=list)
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
    """Reusable Gemini function-calling base class for specialized security agents."""

    def __init__(
        self,
        name: str,
        system_instruction: str,
        tools: List[Callable],
        model_name: str = "gemini-2.5-flash",
        max_tool_steps: int = 6,
        temperature: float = 0.2,
    ):
        self.name = name
        self.system_instruction = system_instruction
        self.tools = tools
        self.tool_map = {fn.__name__: fn for fn in tools}
        self.model_name = model_name
        self.max_tool_steps = max_tool_steps
        self.temperature = temperature

    def run_sync(
        self,
        client: genai.Client,
        prompt: str,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> AgentResult:
        tools_called: List[str] = []
        config = types.GenerateContentConfig(
            system_instruction=self.system_instruction,
            tools=self.tools if self.tools else None,
            temperature=self.temperature,
        )

        contents = [
            types.Content(
                role="user",
                parts=[types.Part.from_text(text=prompt)],
            )
        ]

        final_text = ""

        for _ in range(self.max_tool_steps):
            response = client.models.generate_content(
                model=self.model_name,
                contents=contents,
                config=config,
            )

            function_calls = response.function_calls
            if not function_calls or not self.tools:
                final_text = (response.text or f"{self.name} completed with no output.").strip()
                break

            if response.candidates and response.candidates[0].content:
                contents.append(response.candidates[0].content)

            tool_response_parts = []
            for call in function_calls:
                fn_name = call.name
                fn_args = dict(call.args) if call.args else {}
                tools_called.append(fn_name)
                if on_activity:
                    on_activity(f"{self.name} -> `{fn_name}`")
                logger.info(f"[{self.name}] Tool call: {fn_name}({fn_args})")

                fn = self.tool_map.get(fn_name)
                if fn:
                    try:
                        result = fn(**fn_args)
                    except Exception as tool_err:
                        result = {"error": str(tool_err)}
                else:
                    result = {"error": f"Unknown tool: {fn_name}"}

                tool_response_parts.append(
                    types.Part.from_function_response(
                        name=fn_name,
                        response={"result": json.loads(json.dumps(result, default=str))},
                    )
                )

            contents.append(types.Content(role="user", parts=tool_response_parts))
        else:
            summary_resp = client.models.generate_content(
                model=self.model_name,
                contents=contents
                + [
                    types.Content(
                        role="user",
                        parts=[
                            types.Part.from_text(
                                text="Provide your final concise security assessment now."
                            )
                        ],
                    )
                ],
                config=types.GenerateContentConfig(
                    system_instruction=self.system_instruction,
                    temperature=self.temperature,
                ),
            )
            final_text = (summary_resp.text or f"{self.name} reached max tool steps.").strip()

        severity = extract_severity(final_text)
        return AgentResult(
            agent_name=self.name,
            severity=severity,
            summary=final_text,
            tools_used=sorted(set(tools_called)),
        )

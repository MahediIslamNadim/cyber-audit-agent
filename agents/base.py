import json
import logging
from dataclasses import dataclass, field
from typing import Callable, List, Optional
from google import genai
from google.genai import types
from event_bus import event_bus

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


def _summarize_tool_result(result: object) -> str:
    if isinstance(result, dict):
        if "error" in result:
            return f"error: {str(result['error'])[:140]}"
        if "files" in result and isinstance(result["files"], list):
            return f"found {len(result['files'])} files"
        if "secret_matches" in result:
            return f"{result.get('count', 0)} secret matches in {result.get('file', 'file')}"
        if "matches" in result and "patterns_checked" in result:
            return f"{result.get('count', 0)} learned pattern matches ({result.get('patterns_checked', 0)} checked)"
        if "lines_returned" in result:
            return f"read {result['lines_returned']} lines from {result.get('log_type', 'log')}"
        if "file" in result and "content" in result:
            return f"read {len(str(result['content']))} chars from {result['file']}"
        if "command" in result:
            return f"{result['command']} completed"
    return str(result)[:140]


class BaseAgent:
    """Reusable Gemini function-calling base class with real-time WebSocket event streaming."""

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

        for step_idx in range(1, self.max_tool_steps + 1):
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

                args_preview = json.dumps(fn_args, ensure_ascii=False)[:160]
                if on_activity:
                    on_activity(f"{self.name} -> `{fn_name}`")

                event_bus.emit(
                    event_type="tool_call",
                    source=self.name,
                    message=f"Step {step_idx}: {fn_name}({args_preview})",
                    level="tool",
                    meta={"tool": fn_name, "args": fn_args},
                )
                logger.info(f"[{self.name}] Tool call: {fn_name}({fn_args})")

                fn = self.tool_map.get(fn_name)
                if fn:
                    try:
                        result = fn(**fn_args)
                    except Exception as tool_err:
                        result = {"error": str(tool_err)}
                else:
                    result = {"error": f"Unknown tool: {fn_name}"}

                result_summary = _summarize_tool_result(result)
                res_level = "warn" if isinstance(result, dict) and "error" in result else "info"
                event_bus.emit(
                    event_type="tool_result",
                    source=self.name,
                    message=f"{fn_name} -> {result_summary}",
                    level=res_level,
                    meta={"tool": fn_name},
                )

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

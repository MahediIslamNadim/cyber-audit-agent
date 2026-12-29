import os
import re
import json
import inspect
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple, Union, get_args, get_origin
import httpx
from dotenv import load_dotenv
from event_bus import event_bus

try:
    from google import genai
    from google.genai import types as genai_types
except ImportError:
    genai = None
    genai_types = None

load_dotenv()
logger = logging.getLogger(__name__)


def _env_float(key: str, default: float, min_val: float = 10.0) -> float:
    try:
        return max(min_val, float(os.getenv(key) or str(default)))
    except ValueError:
        return default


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
        if "matches" in result and "rules_checked" in result:
            return f"{result.get('match_count', 0)} YAML rule matches ({result.get('rules_checked', 0)} checked)"
        if "vulnerable_count" in result:
            return f"{result['vulnerable_count']} CVEs across {result.get('packages_checked', 0)} packages"
        if "lines_returned" in result:
            return f"read {result['lines_returned']} lines from {result.get('log_type', 'log')}"
        if "file" in result and "content" in result:
            return f"read {len(str(result['content']))} chars from {result['file']}"
        if "command" in result:
            return f"{result['command']} completed"
    return str(result)[:140]


def _python_type_to_json_type(annotation: Any) -> str:
    origin = get_origin(annotation)
    if origin is Union:
        non_none = [arg for arg in get_args(annotation) if arg is not type(None)]
        if non_none:
            return _python_type_to_json_type(non_none[0])
    if origin in (list, tuple, set) or annotation in (list,):
        return "array"
    if origin is dict or annotation in (dict,):
        return "object"
    if annotation is bool:
        return "boolean"
    if annotation is int:
        return "integer"
    if annotation is float:
        return "number"
    return "string"


def _build_openai_tool_schemas(tools: List[Callable]) -> List[Dict[str, Any]]:
    schemas: List[Dict[str, Any]] = []
    for fn in tools:
        sig = inspect.signature(fn)
        properties: Dict[str, Any] = {}
        required: List[str] = []
        for param_name, param in sig.parameters.items():
            json_type = _python_type_to_json_type(param.annotation)
            prop: Dict[str, Any] = {"type": json_type}
            if json_type == "array":
                prop["items"] = {"type": "string"}
            properties[param_name] = prop
            if param.default is inspect.Parameter.empty:
                required.append(param_name)

        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": fn.__name__,
                    "description": (inspect.getdoc(fn) or fn.__name__)[:350],
                    "parameters": {
                        "type": "object",
                        "properties": properties,
                        "required": required,
                    },
                },
            }
        )
    return schemas


def _build_react_tools_prompt(tools: List[Callable]) -> str:
    lines = [
        "\n--- AVAILABLE TOOLS ---",
        "You can call one tool at a time by replying ONLY with a valid JSON object in this exact format:",
        '{"tool": "<tool_name>", "args": {<arguments>}}',
        "Do NOT wrap extra explanation around the JSON when calling a tool.",
        "When you have gathered enough evidence and are ready to give your final report, reply normally in Markdown (without a JSON tool call).\n",
    ]
    for fn in tools:
        sig = inspect.signature(fn)
        doc = (inspect.getdoc(fn) or "").splitlines()[0] if inspect.getdoc(fn) else ""
        lines.append(f"- `{fn.__name__}{sig}`: {doc}")
    return "\n".join(lines)


def _extract_react_tool_call(text: str, valid_tool_names: set[str]) -> Optional[Tuple[str, Dict[str, Any]]]:
    cleaned = (text or "").strip()
    if not cleaned:
        return None

    candidates = [cleaned]
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    candidates.extend(fenced)

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        candidates.append(cleaned[start : end + 1])

    for cand in candidates:
        try:
            obj = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("tool"), str):
            tool_name = obj["tool"].strip()
            if tool_name in valid_tool_names:
                raw_args = obj.get("args", {})
                if not isinstance(raw_args, dict):
                    raw_args = {}
                return tool_name, raw_args
    return None


def _extract_by_path(data: Any, path: str) -> Optional[str]:
    if not path:
        return None
    curr = data
    for key in path.split("."):
        if isinstance(curr, dict) and key in curr:
            curr = curr[key]
        elif isinstance(curr, list) and key.isdigit() and int(key) < len(curr):
            curr = curr[int(key)]
        else:
            return None
    return curr if isinstance(curr, str) else json.dumps(curr, ensure_ascii=False)


def _auto_extract_text(data: Any) -> str:
    if isinstance(data, str):
        return data
    if isinstance(data, dict):
        choices = data.get("choices")
        if isinstance(choices, list) and choices:
            first = choices[0]
            if isinstance(first, dict):
                msg = first.get("message")
                if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                    return msg["content"]
                if isinstance(first.get("text"), str):
                    return first["text"]
        for key in ("response", "text", "output", "reply", "content", "answer", "result", "message"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                return val
            if isinstance(val, dict):
                nested = _auto_extract_text(val)
                if nested:
                    return nested
    return json.dumps(data, ensure_ascii=False)[:4000]


class LLMRouter:
    """
    Universal LLM Router supporting:
      1. `freellmapi` — Any OpenAI-compatible /v1/chat/completions endpoint
      2. `custom_http` — Any custom HTTP POST LLM endpoint configurable via .env / Web Setup
      3. `gemini` — Google Gemini API (google-genai SDK)
    Supports live hot-reload from Web Setup UI without server restart.
    """

    def __init__(self):
        self.last_provider_used: str = "none"
        self.fallback_events: int = 0
        self.last_provider_error: Optional[str] = None
        self.reload()

    def reload(self) -> Dict[str, Any]:
        """Re-reads LLM configuration from environment variables (called on boot & Web Setup save)."""
        self.primary_provider: str = (os.getenv("LLM_PROVIDER") or "freellmapi").strip().lower()
        raw_order = os.getenv("LLM_FALLBACK_ORDER") or f"{self.primary_provider},custom_http,gemini"
        self.fallback_order: List[str] = [p.strip().lower() for p in raw_order.split(",") if p.strip()]
        if self.primary_provider and self.primary_provider not in self.fallback_order:
            self.fallback_order.insert(0, self.primary_provider)

        self.timeout: float = _env_float("LLM_TIMEOUT_SECONDS", 90.0, min_val=10.0)

        # OpenAI-compatible (freellmapi)
        self.freellm_base_url: str = (os.getenv("FREELLM_BASE_URL") or "").strip().rstrip("/")
        self.freellm_api_key: str = (os.getenv("FREELLM_API_KEY") or "dummy-key").strip()
        self.freellm_model: str = (os.getenv("FREELLM_MODEL") or "gpt-4o-mini").strip()
        self.freellm_native_tools: bool = (os.getenv("FREELLM_NATIVE_TOOLS") or "false").lower() == "true"

        # Custom HTTP POST
        self.custom_url: str = (os.getenv("CUSTOM_LLM_URL") or "").strip()
        self.custom_api_key: str = (os.getenv("CUSTOM_LLM_API_KEY") or "").strip()
        self.custom_auth_header: str = (os.getenv("CUSTOM_LLM_AUTH_HEADER") or "Authorization").strip()
        self.custom_auth_prefix: str = (os.getenv("CUSTOM_LLM_AUTH_PREFIX") or "Bearer").strip()
        self.custom_prompt_field: str = (os.getenv("CUSTOM_LLM_PROMPT_FIELD") or "prompt").strip() or "prompt"
        self.custom_system_field: str = (os.getenv("CUSTOM_LLM_SYSTEM_FIELD") or "system").strip()
        self.custom_model: str = (os.getenv("CUSTOM_LLM_MODEL") or "").strip()
        self.custom_response_path: str = (os.getenv("CUSTOM_LLM_RESPONSE_PATH") or "").strip()

        # Google Gemini
        self.gemini_api_key: str = (os.getenv("GEMINI_API_KEY") or "").strip()
        self.gemini_model: str = (os.getenv("GEMINI_MODEL") or "gemini-2.5-flash").strip()
        self._gemini_client = (
            genai.Client(api_key=self.gemini_api_key)
            if (genai and self.gemini_api_key and self.gemini_api_key != "your_gemini_api_key_here")
            else None
        )
        return self.get_status()

    def is_provider_configured(self, provider: str) -> bool:
        if provider in ("freellmapi", "openai"):
            return bool(self.freellm_base_url and "your-freellm-vps-ip" not in self.freellm_base_url)
        if provider == "custom_http":
            return bool(self.custom_url)
        if provider == "gemini":
            return self._gemini_client is not None
        return False

    def get_active_chain(self) -> List[str]:
        chain: List[str] = []
        for p in self.fallback_order:
            norm = "freellmapi" if p == "openai" else p
            if norm not in chain and self.is_provider_configured(norm):
                chain.append(norm)
        return chain

    def get_status(self) -> Dict[str, Any]:
        chain = self.get_active_chain()
        return {
            "primary_provider": self.primary_provider,
            "active_chain": chain,
            "last_provider_used": self.last_provider_used,
            "fallback_events": self.fallback_events,
            "freellm_model": self.freellm_model if "freellmapi" in chain else None,
            "gemini_model": self.gemini_model if "gemini" in chain else None,
            "custom_url_configured": bool(self.custom_url),
        }

    def _execute_tool(
        self,
        agent_name: str,
        step_idx: int,
        fn_name: str,
        fn_args: Dict[str, Any],
        tool_map: Dict[str, Callable],
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> Any:
        args_preview = json.dumps(fn_args, ensure_ascii=False)[:160]
        if on_activity:
            on_activity(f"{agent_name} -> `{fn_name}`")

        event_bus.emit(
            event_type="tool_call",
            source=agent_name,
            message=f"Step {step_idx}: {fn_name}({args_preview})",
            level="tool",
            meta={"tool": fn_name, "args": fn_args},
        )
        logger.info(f"[{agent_name}] Tool call: {fn_name}({fn_args})")

        fn = tool_map.get(fn_name)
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
            source=agent_name,
            message=f"{fn_name} -> {result_summary}",
            level=res_level,
            meta={"tool": fn_name},
        )
        return result

    def _freellm_endpoint(self) -> str:
        if self.freellm_base_url.endswith("/chat/completions"):
            return self.freellm_base_url
        if self.freellm_base_url.endswith("/v1"):
            return f"{self.freellm_base_url}/chat/completions"
        return f"{self.freellm_base_url}/v1/chat/completions"

    def _freellm_models_endpoint(self) -> str:
        base = self.freellm_base_url
        if base.endswith("/chat/completions"):
            return base[: -len("/chat/completions")] + "/models"
        if base.endswith("/v1"):
            return f"{base}/models"
        return f"{base}/v1/models"

    def fetch_freellm_models(self) -> Dict[str, Any]:
        """Query the configured OpenAI-compatible /v1/models endpoint to discover active models."""
        if not self.is_provider_configured("freellmapi"):
            return {"ok": False, "models": [], "error": "FREELLM_BASE_URL is not configured yet."}
        url = self._freellm_models_endpoint()
        headers = {
            "Authorization": f"Bearer {self.freellm_api_key}",
            "Accept": "application/json",
        }
        try:
            with httpx.Client(timeout=12.0) as client:
                resp = client.get(url, headers=headers)
            if resp.status_code >= 400:
                return {
                    "ok": False,
                    "models": [],
                    "endpoint": url,
                    "error": f"HTTP {resp.status_code}: {resp.text[:300]}",
                }
            payload = resp.json()
            raw_list = payload.get("data") if isinstance(payload, dict) else payload
            models: List[str] = []
            if isinstance(raw_list, list):
                for item in raw_list:
                    if isinstance(item, dict) and item.get("id"):
                        models.append(str(item["id"]))
                    elif isinstance(item, str) and item.strip():
                        models.append(item.strip())
            return {"ok": True, "models": sorted(set(models)), "endpoint": url}
        except Exception as exc:
            return {"ok": False, "models": [], "endpoint": url, "error": str(exc)}

    def _call_freellm_chat(
        self,
        messages: List[Dict[str, Any]],
        temperature: float = 0.2,
        openai_tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.freellm_api_key:
            headers["Authorization"] = f"Bearer {self.freellm_api_key}"

        payload: Dict[str, Any] = {
            "model": self.freellm_model,
            "messages": messages,
            "temperature": temperature,
        }
        if openai_tools:
            payload["tools"] = openai_tools
            payload["tool_choice"] = "auto"

        resp = httpx.post(
            self._freellm_endpoint(),
            headers=headers,
            json=payload,
            timeout=self.timeout,
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"freellmapi HTTP {resp.status_code}: {resp.text[:240]}")
        return resp.json()

    def _run_freellm_loop(
        self,
        agent_name: str,
        system_instruction: str,
        prompt: str,
        tools: List[Callable],
        max_tool_steps: int,
        temperature: float,
        on_activity: Optional[Callable[[str], None]],
    ) -> Tuple[str, List[str]]:
        tool_map = {fn.__name__: fn for fn in tools}
        tools_called: List[str] = []

        if tools and self.freellm_native_tools:
            openai_tools = _build_openai_tool_schemas(tools)
            messages: List[Dict[str, Any]] = [
                {"role": "system", "content": system_instruction},
                {"role": "user", "content": prompt},
            ]
            for step_idx in range(1, max_tool_steps + 1):
                data = self._call_freellm_chat(messages, temperature=temperature, openai_tools=openai_tools)
                choice = (data.get("choices") or [{}])[0]
                msg = choice.get("message") or {}
                tool_calls = msg.get("tool_calls") or []

                if not tool_calls:
                    return (msg.get("content") or _auto_extract_text(data)).strip(), sorted(set(tools_called))

                messages.append(msg)
                for tc in tool_calls:
                    fn_block = tc.get("function") or {}
                    fn_name = fn_block.get("name", "")
                    raw_args = fn_block.get("arguments", "{}")
                    try:
                        fn_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
                    except json.JSONDecodeError:
                        fn_args = {}

                    tools_called.append(fn_name)
                    result = self._execute_tool(agent_name, step_idx, fn_name, fn_args, tool_map, on_activity)
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.get("id", f"call_{step_idx}"),
                            "content": json.dumps(result, default=str, ensure_ascii=False)[:8000],
                        }
                    )

            messages.append({"role": "user", "content": "Provide your final concise security report now."})
            final_data = self._call_freellm_chat(messages, temperature=temperature)
            return _auto_extract_text(final_data).strip(), sorted(set(tools_called))

        sys_prompt = system_instruction + (_build_react_tools_prompt(tools) if tools else "")
        messages = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": prompt},
        ]

        if not tools:
            data = self._call_freellm_chat(messages, temperature=temperature)
            return _auto_extract_text(data).strip(), []

        for step_idx in range(1, max_tool_steps + 1):
            data = self._call_freellm_chat(messages, temperature=temperature)
            reply_text = _auto_extract_text(data).strip()
            parsed = _extract_react_tool_call(reply_text, set(tool_map.keys()))

            if not parsed:
                return reply_text, sorted(set(tools_called))

            fn_name, fn_args = parsed
            tools_called.append(fn_name)
            result = self._execute_tool(agent_name, step_idx, fn_name, fn_args, tool_map, on_activity)

            messages.append({"role": "assistant", "content": reply_text})
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"Tool `{fn_name}` output:\n"
                        f"{json.dumps(result, default=str, ensure_ascii=False)[:8000]}\n\n"
                        "Call another tool via JSON if needed, or write your final concise Markdown security report now."
                    ),
                }
            )

        messages.append({"role": "user", "content": "Provide your final concise Markdown security report now (no tool calls)."})
        final_data = self._call_freellm_chat(messages, temperature=temperature)
        return _auto_extract_text(final_data).strip(), sorted(set(tools_called))

    def _call_custom_http(self, system_instruction: str, prompt_text: str) -> str:
        headers = {"Content-Type": "application/json"}
        if self.custom_api_key:
            prefix = f"{self.custom_auth_prefix} " if self.custom_auth_prefix else ""
            headers[self.custom_auth_header] = f"{prefix}{self.custom_api_key}"

        payload: Dict[str, Any] = {}
        if self.custom_system_field:
            payload[self.custom_system_field] = system_instruction
            payload[self.custom_prompt_field] = prompt_text
        else:
            payload[self.custom_prompt_field] = f"{system_instruction}\n\n{prompt_text}"

        if self.custom_model:
            payload["model"] = self.custom_model

        resp = httpx.post(self.custom_url, headers=headers, json=payload, timeout=self.timeout)
        if resp.status_code >= 400:
            raise RuntimeError(f"custom_http HTTP {resp.status_code}: {resp.text[:240]}")

        try:
            data = resp.json()
        except ValueError:
            return resp.text.strip()

        if self.custom_response_path:
            extracted = _extract_by_path(data, self.custom_response_path)
            if extracted is not None:
                return extracted.strip()
        return _auto_extract_text(data).strip()

    def _run_custom_http_loop(
        self,
        agent_name: str,
        system_instruction: str,
        prompt: str,
        tools: List[Callable],
        max_tool_steps: int,
        on_activity: Optional[Callable[[str], None]],
    ) -> Tuple[str, List[str]]:
        tool_map = {fn.__name__: fn for fn in tools}
        tools_called: List[str] = []
        sys_prompt = system_instruction + (_build_react_tools_prompt(tools) if tools else "")

        if not tools:
            return self._call_custom_http(sys_prompt, prompt), []

        transcript = [f"USER:\n{prompt}"]
        for step_idx in range(1, max_tool_steps + 1):
            reply_text = self._call_custom_http(sys_prompt, "\n\n".join(transcript))
            parsed = _extract_react_tool_call(reply_text, set(tool_map.keys()))
            if not parsed:
                return reply_text, sorted(set(tools_called))

            fn_name, fn_args = parsed
            tools_called.append(fn_name)
            result = self._execute_tool(agent_name, step_idx, fn_name, fn_args, tool_map, on_activity)
            transcript.append(f"ASSISTANT:\n{reply_text}")
            transcript.append(
                f"TOOL_OUTPUT ({fn_name}):\n{json.dumps(result, default=str, ensure_ascii=False)[:6000]}\n"
                "Continue with another JSON tool call or write the final Markdown report."
            )

        transcript.append("USER:\nWrite your final concise Markdown security report now (no tool calls).")
        return self._call_custom_http(sys_prompt, "\n\n".join(transcript)), sorted(set(tools_called))

    def _run_gemini_loop(
        self,
        agent_name: str,
        system_instruction: str,
        prompt: str,
        tools: List[Callable],
        max_tool_steps: int,
        temperature: float,
        on_activity: Optional[Callable[[str], None]],
    ) -> Tuple[str, List[str]]:
        if not self._gemini_client or not genai_types:
            raise RuntimeError("Gemini client is not configured.")

        tool_map = {fn.__name__: fn for fn in tools}
        tools_called: List[str] = []
        config = genai_types.GenerateContentConfig(
            system_instruction=system_instruction,
            tools=tools if tools else None,
            temperature=temperature,
        )
        contents = [
            genai_types.Content(
                role="user",
                parts=[genai_types.Part.from_text(text=prompt)],
            )
        ]

        for step_idx in range(1, max_tool_steps + 1):
            response = self._gemini_client.models.generate_content(
                model=self.gemini_model,
                contents=contents,
                config=config,
            )
            function_calls = response.function_calls
            if not function_calls or not tools:
                return (response.text or f"{agent_name} completed with no output.").strip(), sorted(set(tools_called))

            if response.candidates and response.candidates[0].content:
                contents.append(response.candidates[0].content)

            tool_response_parts = []
            for call in function_calls:
                fn_name = call.name
                fn_args = dict(call.args) if call.args else {}
                tools_called.append(fn_name)
                result = self._execute_tool(agent_name, step_idx, fn_name, fn_args, tool_map, on_activity)
                tool_response_parts.append(
                    genai_types.Part.from_function_response(
                        name=fn_name,
                        response={"result": json.loads(json.dumps(result, default=str))},
                    )
                )
            contents.append(genai_types.Content(role="user", parts=tool_response_parts))

        summary_resp = self._gemini_client.models.generate_content(
            model=self.gemini_model,
            contents=contents
            + [
                genai_types.Content(
                    role="user",
                    parts=[genai_types.Part.from_text(text="Provide your final concise security assessment now.")],
                )
            ],
            config=genai_types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=temperature,
            ),
        )
        return (summary_resp.text or f"{agent_name} reached max tool steps.").strip(), sorted(set(tools_called))

    def run_tool_loop(
        self,
        agent_name: str,
        system_instruction: str,
        prompt: str,
        tools: List[Callable],
        max_tool_steps: int = 6,
        temperature: float = 0.2,
        on_activity: Optional[Callable[[str], None]] = None,
    ) -> Tuple[str, List[str], str]:
        chain = self.get_active_chain()
        if not chain:
            raise ValueError(
                "No LLM provider configured! Open /setup in the Web Interface to configure freellmapi, custom_http, or Gemini."
            )

        errors: List[str] = []
        for idx, provider in enumerate(chain):
            try:
                if idx > 0:
                    self.fallback_events += 1
                    event_bus.emit(
                        event_type="llm_fallback",
                        source="LLMRouter",
                        message=f"Falling back to provider `{provider}` for {agent_name}...",
                        level="warn",
                    )

                if provider == "freellmapi":
                    text, called = self._run_freellm_loop(
                        agent_name, system_instruction, prompt, tools, max_tool_steps, temperature, on_activity
                    )
                elif provider == "custom_http":
                    text, called = self._run_custom_http_loop(
                        agent_name, system_instruction, prompt, tools, max_tool_steps, on_activity
                    )
                elif provider == "gemini":
                    text, called = self._run_gemini_loop(
                        agent_name, system_instruction, prompt, tools, max_tool_steps, temperature, on_activity
                    )
                else:
                    raise ValueError(f"Unknown LLM provider: {provider}")

                self.last_provider_used = provider
                self.last_provider_error = None
                return text, called, provider

            except Exception as exc:
                err_str = f"{provider}: {exc}"
                errors.append(err_str)
                self.last_provider_error = err_str
                logger.warning(f"[LLMRouter] Provider '{provider}' failed for {agent_name}: {exc}")

        raise RuntimeError("All configured LLM providers failed -> " + " | ".join(errors))

    def generate_text(
        self,
        agent_name: str,
        system_instruction: str,
        prompt: str,
        temperature: float = 0.15,
    ) -> Tuple[str, str]:
        text, _, provider = self.run_tool_loop(
            agent_name=agent_name,
            system_instruction=system_instruction,
            prompt=prompt,
            tools=[],
            max_tool_steps=1,
            temperature=temperature,
            on_activity=None,
        )
        return text, provider

    def test_connection(self) -> Dict[str, Any]:
        try:
            reply, provider = self.generate_text(
                agent_name="LLMHealthCheck",
                system_instruction="You are a concise health-check responder.",
                prompt="Reply with exactly: OK",
                temperature=0.0,
            )
            return {"ok": True, "provider": provider, "reply": reply[:120]}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "status": self.get_status()}


llm_router = LLMRouter()

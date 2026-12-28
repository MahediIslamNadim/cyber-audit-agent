import inspect
import json
import logging
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple, Type, TypeVar, Union, get_args, get_origin

import httpx
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from event_bus import event_bus

try:
    from google import genai
    from google.genai import types as genai_types
except ImportError:
    genai = None
    genai_types = None

load_dotenv()
logger = logging.getLogger(__name__)

TModel = TypeVar("TModel", bound=BaseModel)
CircuitState = Literal["closed", "open", "half_open"]

_RETRYABLE_STATUS_RE = re.compile(r"\bHTTP\s+(408|425|429|500|502|503|504)\b", re.IGNORECASE)
_NON_RETRYABLE_STATUS_RE = re.compile(r"\bHTTP\s+(400|401|403|404|405|422)\b", re.IGNORECASE)


def _env_float(key: str, default: float, min_val: float = 10.0, max_val: Optional[float] = None) -> float:
    try:
        val = float(os.getenv(key) or str(default))
    except ValueError:
        val = default
    val = max(min_val, val)
    if max_val is not None:
        val = min(max_val, val)
    return val


def _env_int(key: str, default: int, min_val: int = 0, max_val: Optional[int] = None) -> int:
    try:
        val = int(os.getenv(key) or str(default))
    except ValueError:
        val = default
    val = max(min_val, val)
    if max_val is not None:
        val = min(max_val, val)
    return val


class ToolCallPayload(BaseModel):
    """Strict Pydantic schema for ReAct / JSON tool-call payloads."""

    model_config = ConfigDict(extra="ignore")

    tool: str = Field(..., min_length=1)
    args: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("tool")
    @classmethod
    def _strip_tool_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("tool name must not be blank")
        return cleaned

    @field_validator("args", mode="before")
    @classmethod
    def _coerce_none_args(cls, value: Any) -> Any:
        if value is None:
            return {}
        return value


class ProviderMetrics(BaseModel):
    """Per-provider latency, error, retry, and circuit-breaker telemetry."""

    model_config = ConfigDict(extra="forbid")

    requests: int = 0
    successes: int = 0
    failures: int = 0
    retries: int = 0
    circuit_trips: int = 0
    consecutive_failures: int = 0
    total_latency_ms: float = 0.0
    avg_latency_ms: float = 0.0
    last_latency_ms: Optional[float] = None
    last_error: Optional[str] = None
    circuit_state: CircuitState = "closed"
    circuit_open_until: Optional[float] = None


class LLMRouterStatus(BaseModel):
    """Validated status snapshot exposed by LLMRouter.get_status()."""

    model_config = ConfigDict(extra="forbid")

    primary_provider: str
    active_chain: List[str] = Field(default_factory=list)
    last_provider_used: str = "none"
    fallback_events: int = 0
    freellm_model: Optional[str] = None
    gemini_model: Optional[str] = None
    custom_url_configured: bool = False
    circuit_breaker: Dict[str, Any] = Field(default_factory=dict)
    provider_metrics: Dict[str, Dict[str, Any]] = Field(default_factory=dict)


class ProviderCircuitBreaker:
    """Thread-safe per-provider circuit breaker with latency and error tracking."""

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_seconds = max(1.0, float(recovery_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self._metrics: Dict[str, ProviderMetrics] = {}

    def configure(self, failure_threshold: int, recovery_seconds: float) -> None:
        with self._lock:
            self.failure_threshold = max(1, int(failure_threshold))
            self.recovery_seconds = max(1.0, float(recovery_seconds))

    def _ensure_entry(self, provider: str) -> ProviderMetrics:
        entry = self._metrics.get(provider)
        if entry is None:
            entry = ProviderMetrics()
            self._metrics[provider] = entry
        return entry

    def allow_request(self, provider: str) -> bool:
        with self._lock:
            entry = self._ensure_entry(provider)
            if entry.circuit_state == "open":
                now = self._clock()
                if entry.circuit_open_until is not None and now >= entry.circuit_open_until:
                    entry.circuit_state = "half_open"
                    entry.circuit_open_until = None
                    return True
                return False
            return True

    def record_retry(self, provider: str) -> None:
        with self._lock:
            entry = self._ensure_entry(provider)
            entry.retries += 1

    def record_success(self, provider: str, latency_ms: float) -> None:
        latency = round(max(0.0, float(latency_ms)), 2)
        with self._lock:
            entry = self._ensure_entry(provider)
            entry.requests += 1
            entry.successes += 1
            entry.consecutive_failures = 0
            entry.last_error = None
            entry.last_latency_ms = latency
            entry.total_latency_ms = round(entry.total_latency_ms + latency, 2)
            entry.avg_latency_ms = round(entry.total_latency_ms / entry.requests, 2)
            entry.circuit_state = "closed"
            entry.circuit_open_until = None

    def record_failure(self, provider: str, error: str, latency_ms: float = 0.0) -> bool:
        """Records a provider failure. Returns True if this failure tripped the circuit open."""
        latency = round(max(0.0, float(latency_ms)), 2)
        with self._lock:
            entry = self._ensure_entry(provider)
            entry.requests += 1
            entry.failures += 1
            entry.consecutive_failures += 1
            entry.last_error = str(error)[:300]
            entry.last_latency_ms = latency
            entry.total_latency_ms = round(entry.total_latency_ms + latency, 2)
            entry.avg_latency_ms = round(entry.total_latency_ms / entry.requests, 2)

            tripped = False
            if entry.circuit_state == "half_open" or entry.consecutive_failures >= self.failure_threshold:
                entry.circuit_state = "open"
                entry.circuit_open_until = round(self._clock() + self.recovery_seconds, 3)
                entry.circuit_trips += 1
                tripped = True
            return tripped

    def get_state(self, provider: str) -> CircuitState:
        with self._lock:
            entry = self._ensure_entry(provider)
            if entry.circuit_state == "open" and entry.circuit_open_until is not None:
                if self._clock() >= entry.circuit_open_until:
                    return "half_open"
            return entry.circuit_state

    def get_metrics(self, provider: str) -> Dict[str, Any]:
        with self._lock:
            entry = self._ensure_entry(provider)
            data = entry.model_dump()
            if data["circuit_state"] == "open" and data["circuit_open_until"] is not None:
                remaining = max(0.0, round(data["circuit_open_until"] - self._clock(), 2))
                data["cooldown_remaining_s"] = remaining
                if remaining == 0.0:
                    data["circuit_state"] = "half_open"
            else:
                data["cooldown_remaining_s"] = 0.0
            return data

    def get_all_metrics(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            providers = list(self._metrics.keys())
        return {provider: self.get_metrics(provider) for provider in providers}

    def reset(self, provider: Optional[str] = None) -> None:
        with self._lock:
            if provider is None:
                self._metrics.clear()
            else:
                self._metrics.pop(provider, None)


def is_retryable_error(exc: Exception) -> bool:
    """Determines whether an LLM provider exception is transient and worth retrying."""
    if isinstance(exc, (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError, TimeoutError, ConnectionError)):
        return True
    if isinstance(exc, ValueError):
        return False

    msg = str(exc)
    if _NON_RETRYABLE_STATUS_RE.search(msg):
        return False
    if _RETRYABLE_STATUS_RE.search(msg):
        return True

    lower = msg.lower()
    transient_markers = (
        "rate limit",
        "too many requests",
        "temporarily unavailable",
        "service unavailable",
        "bad gateway",
        "gateway timeout",
        "timed out",
        "connection reset",
        "overloaded",
    )
    return any(marker in lower for marker in transient_markers)


def extract_json_payload(text: str) -> Any:
    """Extracts and parses a JSON object or array from raw LLM text or fenced code blocks."""
    cleaned = (text or "").strip()
    if not cleaned:
        raise ValueError("Empty LLM response; expected JSON payload.")

    candidates: List[str] = [cleaned]
    fenced = re.findall(r"```(?:json)?\s*([\{\[].*?[\}\]])\s*```", cleaned, flags=re.DOTALL)
    candidates.extend(fenced)

    for open_ch, close_ch in (("{", "}"), ("[", "]")):
        start = cleaned.find(open_ch)
        end = cleaned.rfind(close_ch)
        if start != -1 and end > start:
            candidates.append(cleaned[start : end + 1])

    last_err: Optional[Exception] = None
    for cand in candidates:
        try:
            return json.loads(cand)
        except json.JSONDecodeError as err:
            last_err = err
            continue

    raise ValueError(f"Could not parse valid JSON from LLM response: {last_err}") from last_err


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
        if not isinstance(obj, dict) or "tool" not in obj:
            continue
        try:
            payload = ToolCallPayload.model_validate(obj)
        except ValidationError:
            continue
        if payload.tool in valid_tool_names:
            return payload.tool, payload.args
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
    Includes exponential backoff retry, per-provider circuit breaker, latency/error telemetry,
    strict Pydantic schema validation, and live hot-reload from Web Setup UI without server restart.
    """

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ):
        self._clock = clock
        self._sleeper = sleeper
        self.last_provider_used: str = "none"
        self.fallback_events: int = 0
        self.last_provider_error: Optional[str] = None
        self.circuit_breaker = ProviderCircuitBreaker(clock=clock)
        self.reload()

    def reload(self) -> Dict[str, Any]:
        """Re-reads LLM configuration from environment variables (called on boot & Web Setup save)."""
        self.primary_provider: str = (os.getenv("LLM_PROVIDER") or "freellmapi").strip().lower()
        raw_order = os.getenv("LLM_FALLBACK_ORDER") or f"{self.primary_provider},custom_http,gemini"
        self.fallback_order: List[str] = [p.strip().lower() for p in raw_order.split(",") if p.strip()]
        if self.primary_provider and self.primary_provider not in self.fallback_order:
            self.fallback_order.insert(0, self.primary_provider)

        self.timeout: float = _env_float("LLM_TIMEOUT_SECONDS", 90.0, min_val=10.0)

        # Retry & circuit-breaker settings
        self.max_retries: int = _env_int("LLM_MAX_RETRIES", 2, min_val=0, max_val=5)
        self.retry_base_delay: float = _env_float("LLM_RETRY_BASE_DELAY", 0.5, min_val=0.0, max_val=10.0)
        self.retry_max_delay: float = _env_float("LLM_RETRY_MAX_DELAY", 8.0, min_val=0.1, max_val=30.0)
        cb_threshold = _env_int("LLM_CB_FAILURE_THRESHOLD", 3, min_val=1, max_val=20)
        cb_recovery = _env_float("LLM_CB_RECOVERY_SECONDS", 60.0, min_val=1.0, max_val=3600.0)
        self.circuit_breaker.configure(failure_threshold=cb_threshold, recovery_seconds=cb_recovery)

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

    def get_provider_metrics(self, provider: Optional[str] = None) -> Dict[str, Any]:
        if provider is not None:
            return self.circuit_breaker.get_metrics(provider)
        return self.circuit_breaker.get_all_metrics()

    def reset_circuit_breaker(self, provider: Optional[str] = None) -> None:
        self.circuit_breaker.reset(provider)

    def get_status(self) -> Dict[str, Any]:
        chain = self.get_active_chain()
        status = LLMRouterStatus(
            primary_provider=self.primary_provider,
            active_chain=chain,
            last_provider_used=self.last_provider_used,
            fallback_events=self.fallback_events,
            freellm_model=self.freellm_model if "freellmapi" in chain else None,
            gemini_model=self.gemini_model if "gemini" in chain else None,
            custom_url_configured=bool(self.custom_url),
            circuit_breaker={
                "failure_threshold": self.circuit_breaker.failure_threshold,
                "recovery_seconds": self.circuit_breaker.recovery_seconds,
                "max_retries": self.max_retries,
                "retry_base_delay": self.retry_base_delay,
                "retry_max_delay": self.retry_max_delay,
            },
            provider_metrics=self.circuit_breaker.get_all_metrics(),
        )
        return status.model_dump()

    def _call_with_retry(self, provider: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Executes a provider call with bounded exponential backoff on transient errors."""
        attempt = 0
        while True:
            try:
                return fn(*args, **kwargs)
            except Exception as exc:
                if attempt >= self.max_retries or not is_retryable_error(exc):
                    raise
                delay = min(self.retry_max_delay, self.retry_base_delay * (2**attempt))
                attempt += 1
                self.circuit_breaker.record_retry(provider)
                logger.warning(
                    f"[LLMRouter] Transient error on '{provider}' (retry {attempt}/{self.max_retries} in {delay:.2f}s): {exc}"
                )
                if delay > 0:
                    self._sleeper(delay)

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

    def _post_freellm_chat(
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

    def _call_freellm_chat(
        self,
        messages: List[Dict[str, Any]],
        temperature: float = 0.2,
        openai_tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        return self._call_with_retry(
            "freellmapi",
            self._post_freellm_chat,
            messages,
            temperature,
            openai_tools,
        )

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

    def _post_custom_http(self, system_instruction: str, prompt_text: str) -> str:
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

    def _call_custom_http(self, system_instruction: str, prompt_text: str) -> str:
        return self._call_with_retry(
            "custom_http",
            self._post_custom_http,
            system_instruction,
            prompt_text,
        )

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

    def _call_gemini_generate(self, contents: Any, config: Any) -> Any:
        return self._call_with_retry(
            "gemini",
            self._gemini_client.models.generate_content,
            model=self.gemini_model,
            contents=contents,
            config=config,
        )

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
            response = self._call_gemini_generate(contents=contents, config=config)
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

        summary_resp = self._call_gemini_generate(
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
        attempted = 0
        for idx, provider in enumerate(chain):
            if not self.circuit_breaker.allow_request(provider):
                err_str = f"{provider}: circuit breaker open"
                errors.append(err_str)
                event_bus.emit(
                    event_type="llm_circuit_open",
                    source="LLMRouter",
                    message=f"Skipping provider `{provider}` for {agent_name} (circuit breaker open).",
                    level="warn",
                    meta={"provider": provider, "agent": agent_name},
                )
                logger.warning(f"[LLMRouter] Skipping '{provider}' for {agent_name}: circuit breaker is OPEN.")
                continue

            if idx > 0:
                self.fallback_events += 1
                event_bus.emit(
                    event_type="llm_fallback",
                    source="LLMRouter",
                    message=f"Falling back to provider `{provider}` for {agent_name}...",
                    level="warn",
                )

            attempted += 1
            start_ts = self._clock()
            try:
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

                elapsed_ms = (self._clock() - start_ts) * 1000.0
                self.circuit_breaker.record_success(provider, elapsed_ms)
                self.last_provider_used = provider
                self.last_provider_error = None
                return text, called, provider

            except Exception as exc:
                elapsed_ms = (self._clock() - start_ts) * 1000.0
                tripped = self.circuit_breaker.record_failure(provider, str(exc), elapsed_ms)
                err_str = f"{provider}: {exc}"
                errors.append(err_str)
                self.last_provider_error = err_str
                logger.warning(f"[LLMRouter] Provider '{provider}' failed for {agent_name}: {exc}")
                if tripped:
                    event_bus.emit(
                        event_type="llm_circuit_tripped",
                        source="LLMRouter",
                        message=f"Circuit breaker OPENED for `{provider}` after repeated failures.",
                        level="warn",
                        meta={"provider": provider, "recovery_seconds": self.circuit_breaker.recovery_seconds},
                    )

        if attempted == 0:
            raise RuntimeError("All configured LLM providers have open circuit breakers -> " + " | ".join(errors))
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

    def generate_structured(
        self,
        agent_name: str,
        system_instruction: str,
        prompt: str,
        schema: Type[TModel],
        temperature: float = 0.1,
        max_repair_attempts: int = 1,
    ) -> Tuple[TModel, str]:
        """Generates LLM output and validates it strictly against a Pydantic v2 BaseModel schema."""
        schema_json = json.dumps(schema.model_json_schema(), ensure_ascii=False)
        strict_system = (
            f"{system_instruction}\n\n"
            "OUTPUT CONTRACT:\n"
            "Reply ONLY with valid JSON that strictly conforms to this JSON Schema "
            "(no extra commentary outside JSON):\n"
            f"{schema_json}"
        )

        current_prompt = prompt
        last_error: Optional[Exception] = None
        last_provider = "none"

        for attempt in range(max(0, max_repair_attempts) + 1):
            raw_text, provider = self.generate_text(
                agent_name=agent_name,
                system_instruction=strict_system,
                prompt=current_prompt,
                temperature=temperature,
            )
            last_provider = provider
            try:
                parsed = extract_json_payload(raw_text)
                validated = schema.model_validate(parsed)
                return validated, provider
            except (ValueError, ValidationError) as exc:
                last_error = exc
                logger.warning(
                    f"[LLMRouter] Schema validation failed for {agent_name} (attempt {attempt + 1}): {exc}"
                )
                if attempt >= max(0, max_repair_attempts):
                    break
                current_prompt = (
                    f"Your previous response failed strict JSON schema validation:\n{exc}\n\n"
                    f"Previous output:\n{raw_text[:2000]}\n\n"
                    "Return ONLY corrected valid JSON conforming strictly to the required schema."
                )

        raise ValueError(
            f"Structured output validation failed for {agent_name} via {last_provider}: {last_error}"
        ) from last_error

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

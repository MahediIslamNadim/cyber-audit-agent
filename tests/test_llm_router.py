from typing import Any, Dict, List

import httpx
import pytest
from pydantic import BaseModel, Field, ValidationError

from agents.base import AgentResult, BaseAgent, StructuredAgentReport
from llm_router import (
    LLMRouter,
    ProviderCircuitBreaker,
    ToolCallPayload,
    _extract_react_tool_call,
    extract_json_payload,
    is_retryable_error,
)


class FakeClock:
    def __init__(self, initial: float = 100.0):
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class SampleTriageSchema(BaseModel):
    severity: str = Field(..., pattern="^(INFO|LOW|MEDIUM|HIGH)$")
    score: int = Field(..., ge=0, le=100)
    summary: str = Field(..., min_length=3)


def _make_router(monkeypatch: pytest.MonkeyPatch, clock: FakeClock, sleeps: List[float]) -> LLMRouter:
    monkeypatch.setenv("LLM_PROVIDER", "freellmapi")
    monkeypatch.setenv("LLM_FALLBACK_ORDER", "freellmapi,custom_http")
    monkeypatch.setenv("FREELLM_BASE_URL", "http://127.0.0.1:8080")
    monkeypatch.setenv("FREELLM_API_KEY", "test-key")
    monkeypatch.setenv("FREELLM_MODEL", "test-model")
    monkeypatch.setenv("CUSTOM_LLM_URL", "http://127.0.0.1:8081/generate")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("LLM_MAX_RETRIES", "2")
    monkeypatch.setenv("LLM_RETRY_BASE_DELAY", "0.5")
    monkeypatch.setenv("LLM_RETRY_MAX_DELAY", "4.0")
    monkeypatch.setenv("LLM_CB_FAILURE_THRESHOLD", "2")
    monkeypatch.setenv("LLM_CB_RECOVERY_SECONDS", "30")
    return LLMRouter(clock=clock, sleeper=sleeps.append)


def test_circuit_breaker_lifecycle_and_metrics():
    clock = FakeClock(10.0)
    cb = ProviderCircuitBreaker(failure_threshold=2, recovery_seconds=30.0, clock=clock)

    assert cb.allow_request("freellmapi") is True
    assert cb.record_failure("freellmapi", "HTTP 503", latency_ms=120.0) is False
    assert cb.get_state("freellmapi") == "closed"

    # Second consecutive failure trips circuit open
    assert cb.record_failure("freellmapi", "HTTP 503", latency_ms=180.0) is True
    assert cb.get_state("freellmapi") == "open"
    assert cb.allow_request("freellmapi") is False

    metrics = cb.get_metrics("freellmapi")
    assert metrics["requests"] == 2
    assert metrics["failures"] == 2
    assert metrics["circuit_trips"] == 1
    assert metrics["avg_latency_ms"] == 150.0
    assert metrics["cooldown_remaining_s"] == 30.0

    # Advance past recovery cooldown -> transitions to half-open and allows probe
    clock.advance(31.0)
    assert cb.get_state("freellmapi") == "half_open"
    assert cb.allow_request("freellmapi") is True

    # Failure in half-open immediately re-opens circuit
    assert cb.record_failure("freellmapi", "timeout", latency_ms=200.0) is True
    assert cb.get_state("freellmapi") == "open"

    # After another cooldown, a successful probe closes the circuit
    clock.advance(31.0)
    assert cb.allow_request("freellmapi") is True
    cb.record_success("freellmapi", latency_ms=50.0)
    assert cb.get_state("freellmapi") == "closed"
    metrics_after = cb.get_metrics("freellmapi")
    assert metrics_after["successes"] == 1
    assert metrics_after["consecutive_failures"] == 0
    assert metrics_after["last_error"] is None

    cb.reset("freellmapi")
    assert cb.get_all_metrics() == {}


def test_is_retryable_error_classification():
    assert is_retryable_error(httpx.ReadTimeout("timed out")) is True
    assert is_retryable_error(httpx.ConnectError("refused")) is True
    assert is_retryable_error(RuntimeError("freellmapi HTTP 503: Service Unavailable")) is True
    assert is_retryable_error(RuntimeError("freellmapi HTTP 429: Too Many Requests")) is True
    assert is_retryable_error(RuntimeError("freellmapi HTTP 401: Unauthorized")) is False
    assert is_retryable_error(RuntimeError("freellmapi HTTP 400: Bad Request")) is False
    assert is_retryable_error(ValueError("invalid input")) is False


def test_exponential_backoff_retry_recovers_on_transient_failure(monkeypatch):
    clock = FakeClock()
    sleeps: List[float] = []
    router = _make_router(monkeypatch, clock, sleeps)

    attempts = {"count": 0}

    def flaky_call() -> str:
        attempts["count"] += 1
        if attempts["count"] < 3:
            raise httpx.ReadTimeout("temporary timeout")
        return "recovered"

    result = router._call_with_retry("freellmapi", flaky_call)
    assert result == "recovered"
    assert attempts["count"] == 3
    assert sleeps == [0.5, 1.0]
    assert router.get_provider_metrics("freellmapi")["retries"] == 2


def test_non_retryable_error_does_not_sleep_or_retry(monkeypatch):
    clock = FakeClock()
    sleeps: List[float] = []
    router = _make_router(monkeypatch, clock, sleeps)

    attempts = {"count": 0}

    def auth_fail() -> str:
        attempts["count"] += 1
        raise RuntimeError("freellmapi HTTP 401: Unauthorized")

    with pytest.raises(RuntimeError, match="HTTP 401"):
        router._call_with_retry("freellmapi", auth_fail)

    assert attempts["count"] == 1
    assert sleeps == []
    assert router.get_provider_metrics("freellmapi")["retries"] == 0


def test_router_fallback_and_circuit_breaker_skips_open_provider(monkeypatch):
    clock = FakeClock(100.0)
    sleeps: List[float] = []
    router = _make_router(monkeypatch, clock, sleeps)

    freellm_calls = {"count": 0}
    custom_calls = {"count": 0}

    def failing_freellm(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        freellm_calls["count"] += 1
        clock.advance(0.05)
        raise RuntimeError("freellmapi HTTP 401: bad key")

    def healthy_custom(*args: Any, **kwargs: Any) -> str:
        custom_calls["count"] += 1
        clock.advance(0.02)
        return "SEVERITY: LOW\nAll clear from fallback."

    monkeypatch.setattr(router, "_post_freellm_chat", failing_freellm)
    monkeypatch.setattr(router, "_post_custom_http", healthy_custom)

    # First two calls fail on freellmapi (threshold=2) and fall back to custom_http
    text1, prov1 = router.generate_text("AuditAgent", "sys", "prompt 1")
    text2, prov2 = router.generate_text("AuditAgent", "sys", "prompt 2")
    assert prov1 == "custom_http"
    assert prov2 == "custom_http"
    assert "All clear" in text1 and "All clear" in text2
    assert freellm_calls["count"] == 2
    assert router.circuit_breaker.get_state("freellmapi") == "open"

    # Third call must skip freellmapi immediately because circuit is OPEN
    _, prov3 = router.generate_text("AuditAgent", "sys", "prompt 3")
    assert prov3 == "custom_http"
    assert freellm_calls["count"] == 2
    assert custom_calls["count"] == 3

    status = router.get_status()
    assert status["last_provider_used"] == "custom_http"
    assert status["fallback_events"] == 3
    assert status["provider_metrics"]["freellmapi"]["circuit_state"] == "open"
    assert status["provider_metrics"]["custom_http"]["successes"] == 3
    assert status["provider_metrics"]["custom_http"]["avg_latency_ms"] >= 0.0


def test_router_raises_when_all_circuits_are_open(monkeypatch):
    clock = FakeClock(100.0)
    sleeps: List[float] = []
    router = _make_router(monkeypatch, clock, sleeps)

    for prov in ("freellmapi", "custom_http"):
        router.circuit_breaker.record_failure(prov, "down", 10.0)
        router.circuit_breaker.record_failure(prov, "down", 10.0)

    with pytest.raises(RuntimeError, match="open circuit breakers"):
        router.generate_text("AuditAgent", "sys", "hello")


def test_react_tool_call_pydantic_validation():
    assert _extract_react_tool_call('{"tool": "read_file", "args": {"path": "main.py"}}', {"read_file"}) == (
        "read_file",
        {"path": "main.py"},
    )
    # args: null is coerced cleanly to {}
    assert _extract_react_tool_call('{"tool": "list_files", "args": null}', {"list_files"}) == ("list_files", {})
    # Non-dict args rejected strictly by ToolCallPayload
    assert _extract_react_tool_call('{"tool": "read_file", "args": ["bad"]}', {"read_file"}) is None
    # Blank tool name rejected
    with pytest.raises(ValidationError):
        ToolCallPayload.model_validate({"tool": "   ", "args": {}})


def test_extract_json_payload_and_generate_structured_with_repair(monkeypatch):
    clock = FakeClock()
    sleeps: List[float] = []
    router = _make_router(monkeypatch, clock, sleeps)

    assert extract_json_payload('```json\n{"a": 1}\n```') == {"a": 1}

    responses = iter(
        [
            ('{"severity": "INVALID_LEVEL", "score": 250, "summary": "x"}', "freellmapi"),
            ('```json\n{"severity": "HIGH", "score": 92, "summary": "SQL injection confirmed"}\n```', "freellmapi"),
        ]
    )
    monkeypatch.setattr(router, "generate_text", lambda **kwargs: next(responses))

    model, provider = router.generate_structured(
        agent_name="TriageAgent",
        system_instruction="Return triage JSON.",
        prompt="Analyze finding",
        schema=SampleTriageSchema,
        max_repair_attempts=1,
    )
    assert provider == "freellmapi"
    assert model.severity == "HIGH"
    assert model.score == 92


def test_generate_structured_fails_when_repair_exhausted(monkeypatch):
    clock = FakeClock()
    sleeps: List[float] = []
    router = _make_router(monkeypatch, clock, sleeps)

    monkeypatch.setattr(router, "generate_text", lambda **kwargs: ("not json at all", "freellmapi"))

    with pytest.raises(ValueError, match="Structured output validation failed"):
        router.generate_structured(
            agent_name="TriageAgent",
            system_instruction="Return triage JSON.",
            prompt="Analyze finding",
            schema=SampleTriageSchema,
            max_repair_attempts=1,
        )


def test_agent_result_and_base_agent_structured_validation(monkeypatch):
    # AgentResult normalizes severity and rejects invalid values
    res = AgentResult(agent_name="CodeAuditAgent", severity="high", summary="Found issue")
    assert res.severity == "HIGH"

    with pytest.raises(ValidationError):
        AgentResult(agent_name="CodeAuditAgent", severity="CRITICAL_BOGUS", summary="Bad")

    with pytest.raises(ValidationError):
        AgentResult(agent_name="   ", severity="INFO", summary="Blank name")

    clock = FakeClock()
    sleeps: List[float] = []
    router = _make_router(monkeypatch, clock, sleeps)
    monkeypatch.setattr(
        router,
        "generate_text",
        lambda **kwargs: (
            '{"severity": "medium", "summary": "Hardcoded token detected", '
            '"findings": [{"title": "Hardcoded API key", "severity": "medium", '
            '"file_path": "app.py", "line_number": 12, "confidence": 0.9}]}',
            "freellmapi",
        ),
    )

    agent = BaseAgent(name="CodeAuditAgent", system_instruction="Audit code", tools=[])
    report, agent_result = agent.run_structured(router, "Scan app.py", StructuredAgentReport)
    assert report.severity == "MEDIUM"
    assert len(report.findings) == 1
    assert agent_result.severity == "MEDIUM"
    assert agent_result.provider_used == "freellmapi"
    assert agent_result.latency_ms is not None and agent_result.latency_ms >= 0.0
    assert agent_result.structured_data is not None

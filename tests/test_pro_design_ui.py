"""Verification tests for the enterprise-grade UI redesign (zero AI-vibe styling)."""

from __future__ import annotations

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

import main as app_main

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
TEMPLATE_FILES = ["login.html", "index.html", "setup.html"]


@pytest.mark.parametrize("filename", TEMPLATE_FILES)
def test_templates_remove_ai_vibe_gradients_and_glassmorphism(filename: str) -> None:
    """Ensure all templates eliminate generic AI-dashboard gradients, glow blobs, and blur."""
    content = (TEMPLATES_DIR / filename).read_text(encoding="utf-8")

    # Zero gradients, radial glows, or glassmorphism blur
    assert "linear-gradient" not in content
    assert "radial-gradient" not in content
    assert "backdrop-filter" not in content

    # Zero legacy blue-slate AI dashboard colors or neon cyan/purple accents
    for legacy_hex in ("#070b14", "#0b1120", "#0e1526", "#0f172a", "#0ea5e9", "#a78bfa"):
        assert legacy_hex not in content.lower()

    # Neutral graphite enterprise canvas, monochrome SVG icons, and tabular numbers
    assert "#0c0d10" in content.lower()
    assert "<svg" in content
    assert "tabular-nums" in content


def test_enterprise_ui_renders_all_routes_and_preserves_controls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify /login, /, and /setup render 200 OK with all required controls and IDs intact."""
    client = TestClient(app_main.app)

    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert "Sign In to Console" in login_page.text
    assert "SOC v2" not in login_page.text

    monkeypatch.setattr(
        app_main, "get_optional_user", lambda req: {"username": "admin", "role": "admin"}
    )

    dash = client.get("/")
    assert dash.status_code == 200
    assert "Security Operations Console" in dash.text
    for required_id in (
        'id="statePill"',
        'id="wsPill"',
        'id="llmPill"',
        'id="kpiOpen"',
        'id="terminal"',
        'id="agentGrid"',
        'id="actionsList"',
        'id="chatInput"',
        'id="issuesList"',
        'id="rulesList"',
        'id="reportsList"',
        'class="segmented"',
    ):
        assert required_id in dash.text

    setup = client.get("/setup")
    assert setup.status_code == 200
    for required_id in (
        'id="LLM_PROVIDER"',
        'id="FREELLM_BASE_URL"',
        'id="FREELLM_MODEL"',
        'id="modelsTray"',
        'id="statusBanner"',
        'id="chainInfo"',
        "Fetch Models",
        "Apply Free-Tier Safe Preset",
    ):
        assert required_id in setup.text

"""Offline pytest suite for RT-75 Browser Extension Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from agents.browser_extension_auditor import (
    BrowserExtensionAuditor,
    audit_browser_extension,
)


def test_vulnerable_browser_extension_detects_all_12_rules_and_redacts_secrets(
    tmp_path: Path,
) -> None:
    # Construct synthetic secret dynamically to avoid static secret scanners
    synthetic_secret = "ext_live_" + ("9a8b7c6d" * 3)

    manifest = {
        "name": "Vulnerable Helper Extension",
        "version": "1.0.0",
        "manifest_version": 2,  # EXT-002
        "permissions": [
            "<all_urls>",  # EXT-001
            "debugger",  # EXT-006
            "nativeMessaging",  # EXT-006
        ],
        "content_security_policy": "script-src 'self' 'unsafe-eval' https://cdn.example.net; object-src 'self'",  # EXT-003
        "web_accessible_resources": ["injected.js", "panel.html"],  # EXT-004
        "externally_connectable": {
            "ids": ["*"],  # EXT-005
            "matches": ["*://*/*"],
        },
        "background": {"scripts": ["background.js"]},
        "content_scripts": [
            {"matches": ["https://app.example.com/*"], "js": ["content.js"]}
        ],
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    background_js = "\n".join(
        [
            'importScripts("https://cdn.untrusted.example/sdk.js");',  # EXT-012
            f'const OAUTH_CLIENT_SECRET = "{synthetic_secret}";',  # EXT-010
            "chrome.runtime.onMessageExternal.addListener((msg, sender, sendResponse) => {",  # EXT-009
            "  eval(msg.payload);",  # EXT-007
            "  chrome.storage.sync.set({ auth_token: msg.token });",  # EXT-011
            "  sendResponse({ ok: true });",
            "});",
        ]
    )
    (tmp_path / "background.js").write_text(background_js, encoding="utf-8")

    content_js = "\n".join(
        [
            "function renderBanner(html) {",
            "  document.getElementById('banner').innerHTML = html;",  # EXT-008
            "  window.postMessage({ secret: 'leak' }, '*');",  # EXT-009
            "  localStorage.setItem('jwt_token', 'abc123');",  # EXT-011
            "}",
        ]
    )
    (tmp_path / "content.js").write_text(content_js, encoding="utf-8")

    popup_html = "\n".join(
        [
            "<!doctype html>",
            "<html>",
            "  <head>",
            '    <script src="https://cdn.example.org/analytics.js"></script>',  # EXT-012
            "  </head>",
            "  <body><div id='app'></div></body>",
            "</html>",
        ]
    )
    (tmp_path / "popup.html").write_text(popup_html, encoding="utf-8")

    report = audit_browser_extension(tmp_path)
    detected_rules = {f.rule_id for f in report.findings}

    expected_rules = {f"EXT-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(detected_rules), (
        f"Missing rules: {sorted(expected_rules - detected_rules)}"
    )
    assert report.scanned_files == 4
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.summary_by_severity.get("CRITICAL", 0) >= 3

    # Verify raw secret is redacted in evidence
    ext010_findings = [f for f in report.findings if f.rule_id == "EXT-010"]
    assert ext010_findings
    for finding in ext010_findings:
        assert synthetic_secret not in finding.evidence
        assert "[REDACTED]" in finding.evidence


def test_hardened_mv3_extension_returns_zero_findings(tmp_path: Path) -> None:
    manifest = {
        "name": "Hardened MV3 Extension",
        "version": "2.1.0",
        "manifest_version": 3,
        "permissions": ["activeTab", "storage"],
        "host_permissions": ["https://api.trusted-corp.example/*"],
        "content_security_policy": {
            "extension_pages": "script-src 'self'; object-src 'self'"
        },
        "web_accessible_resources": [
            {
                "resources": ["assets/icon.svg"],
                "matches": ["https://app.trusted-corp.example/*"],
                "use_dynamic_url": True,
            }
        ],
        "externally_connectable": {
            "matches": ["https://app.trusted-corp.example/*"]
        },
        "background": {"service_worker": "service_worker.js"},
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    service_worker_js = "\n".join(
        [
            "// eval('commented out code should be ignored')",
            "/* document.write('commented out block'); */",
            'const API_KEY = "YOUR_API_KEY_PLACEHOLDER";',
            "const ALLOWED_ORIGINS = new Set(['https://app.trusted-corp.example']);",
            "chrome.runtime.onMessageExternal.addListener((msg, sender, sendResponse) => {",
            "  if (!ALLOWED_ORIGINS.has(sender.origin)) return;",
            "  chrome.storage.session.set({ sessionState: msg.state });",
            "  sendResponse({ status: 'ok' });",
            "});",
        ]
    )
    (tmp_path / "service_worker.js").write_text(service_worker_js, encoding="utf-8")

    popup_js = "\n".join(
        [
            "const el = document.getElementById('status');",
            "el.textContent = 'Connected securely';",
            "window.postMessage({ ready: true }, 'https://app.trusted-corp.example');",
        ]
    )
    (tmp_path / "popup.js").write_text(popup_js, encoding="utf-8")

    popup_html = "\n".join(
        [
            "<!doctype html>",
            "<html>",
            "  <head>",
            '    <!-- <script src="https://evil.example/commented.js"></script> -->',
            '    <script src="popup.js"></script>',
            "  </head>",
            "  <body><div id='status'></div></body>",
            "</html>",
        ]
    )
    (tmp_path / "popup.html").write_text(popup_html, encoding="utf-8")

    report = audit_browser_extension(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No browser extension security findings detected." in report.to_markdown()


def test_exports_sarif_markdown_dict_and_single_file_audit(tmp_path: Path) -> None:
    mv3_bad_war = {
        "name": "MV3 Wildcard WAR",
        "version": "1.0.0",
        "manifest_version": 3,
        "web_accessible_resources": [
            {
                "resources": ["frame.html"],
                "matches": ["<all_urls>"],
            }
        ],
    }
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(mv3_bad_war, indent=2), encoding="utf-8")

    auditor = BrowserExtensionAuditor()
    report = auditor.audit_directory(manifest_file)

    assert report.scanned_files == 1
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "EXT-004"

    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 15
    assert as_dict["grade"] == "B"
    assert len(as_dict["findings"]) == 1

    md = report.to_markdown()
    assert "# Browser Extension Security Audit Report (RT-75)" in md
    assert "`EXT-004`" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/browser-extension-auditor"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert run["results"][0]["ruleId"] == "EXT-004"
    assert run["results"][0]["level"] == "error"
    assert "primaryLocationLineHash" in run["results"][0]["partialFingerprints"]

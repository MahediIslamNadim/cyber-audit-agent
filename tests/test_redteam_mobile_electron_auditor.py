"""Unit tests for RT-37: Mobile, Electron & Cross-Platform App Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_mobile_electron_auditor import (
    MobileElectronAuditor,
    run_mobile_electron_audit,
)


def test_detects_all_six_mobile_electron_rules_and_redacts_secrets() -> None:
    """Ensure MOB-001 through MOB-006 trigger accurately and literals are redacted."""
    sample = """
    // Electron BrowserWindow misconfiguration
    const win = new BrowserWindow({
        webPreferences: {
            nodeIntegration: true,
            webSecurity: false,
        }
    });
    // Android Manifest & WebView & Storage
    <application android:debuggable="true">
    <service android:name=".SyncService" android:exported="true" />
    webView.getSettings().setAllowUniversalAccessFromFileURLs(true);
    AsyncStorage.setItem("api_key", "sk_live_SuperSecretMobileKey99");
    """
    auditor = MobileElectronAuditor()
    findings = auditor.scan_text(sample, source_name="app_bundle.js")
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {"MOB-001", "MOB-002", "MOB-003", "MOB-004", "MOB-005", "MOB-006"}
    storage_finding = next(f for f in findings if f.rule_id == "MOB-006")
    assert "sk_live_SuperSecretMobileKey99" not in storage_finding.snippet
    assert "[REDACTED]" in storage_finding.snippet


def test_detects_ios_plist_ats_bypass_and_react_native_webview() -> None:
    """Check multi-line iOS Info.plist NSAllowsArbitraryLoads and RN WebView props."""
    plist_and_rn = """
    <dict>
        <key>NSAppTransportSecurity</key>
        <dict>
            <key>NSAllowsArbitraryLoads</key>
            <true/>
        </dict>
    </dict>
    <WebView allowUniversalAccessFromFileURLs={true} mixedContentMode="always" />
    """
    auditor = MobileElectronAuditor()
    findings = auditor.scan_text(plist_and_rn, source_name="Info.plist")
    rule_ids = {f.rule_id for f in findings}

    assert "MOB-002" in rule_ids
    assert "MOB-004" in rule_ids


def test_hardened_electron_and_android_config_produces_zero_findings() -> None:
    """Hardened Electron, Android manifest, and secure storage should score Grade A."""
    secure_code = """
    const win = new BrowserWindow({
        webPreferences: {
            nodeIntegration: false,
            contextIsolation: true,
            sandbox: true,
            webSecurity: true,
        }
    });
    <application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">
    <service android:name=".SyncService" android:exported="true" android:permission="com.example.PERM_SYNC" />
    <receiver android:name=".InternalReceiver" android:exported="false" />
    SecureStore.setItemAsync("access_token", token);
    """
    auditor = MobileElectronAuditor()
    findings = auditor.scan_text(secure_code, source_name="hardened_app.ts")
    assert findings == []


def test_directory_scan_report_serialization_and_size_limit(tmp_path: Path) -> None:
    """Verify directory scanning, skipping Pods/node_modules & oversized files, JSON & Markdown."""
    (tmp_path / "main.js").write_text(
        "const opts = { contextIsolation: false };\n",
        encoding="utf-8",
    )
    (tmp_path / "AndroidManifest.xml").write_text(
        '<application android:usesCleartextTraffic="true" android:allowBackup="true" />\n',
        encoding="utf-8",
    )
    ignored = tmp_path / "Pods"
    ignored.mkdir()
    (ignored / "bad.swift").write_text(
        'UserDefaults.standard.set(val, forKey: "jwt_token")\n',
        encoding="utf-8",
    )

    oversized = tmp_path / "huge.json"
    oversized.write_text("z" * 2048, encoding="utf-8")

    auditor = MobileElectronAuditor(max_file_bytes=1024)
    report = auditor.scan_directory(tmp_path)

    assert report.files_scanned == 2
    assert report.files_skipped == 1
    assert report.severity_counts["critical"] == 1
    assert report.severity_counts["high"] == 2
    assert report.risk_score == 55
    assert report.grade == "D"

    parsed = json.loads(report.to_json())
    assert parsed["total_findings"] == 3
    assert parsed["grade"] == "D"

    md = report.to_markdown()
    assert "# Mobile, Electron & Cross-Platform App Security Audit Report" in md
    assert "MOB-001" in md


def test_run_mobile_electron_audit_single_file(tmp_path: Path) -> None:
    """Convenience entrypoint should support auditing a single file directly."""
    target = tmp_path / "clean_electron.js"
    target.write_text("const prefs = { contextIsolation: true, sandbox: true };\n", encoding="utf-8")

    report = run_mobile_electron_audit(target)
    assert report.files_scanned == 1
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No Mobile or Electron security misconfigurations detected." in report.to_markdown()

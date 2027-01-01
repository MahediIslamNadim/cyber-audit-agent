"""Offline pytest suite for RT-89 ElectronTauriDesktopAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.electron_tauri_desktop_auditor import ElectronTauriDesktopAuditor


def test_detects_all_12_electron_tauri_rules_and_redacts_secrets(tmp_path: Path) -> None:
    synthetic_csc_pw = "sign_pw_" + "9876543210" + "xyz"

    main_ts = tmp_path / "main.ts"
    main_ts.write_text(
        "\n".join(
            [
                "// Comment with nodeIntegration: true should be ignored",
                "const win = new BrowserWindow({ webPreferences: {",
                "  nodeIntegration: true,",
                "  contextIsolation: false,",
                "  webSecurity: false,",
                "  enableRemoteModule: true,",
                "} });",
                "shell.openExternal(userInputUrl);",
                "ipcMain.handle('run', (e, cmd) => child_process.exec(cmd));",
                "app.commandLine.appendSwitch('ignore-certificate-errors');",
                "autoUpdater.setFeedURL({ url: 'http://updates.example.com/app' });",
                "app.commandLine.appendSwitch('remote-debugging-port', '9222');",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    tauri_conf = tmp_path / "tauri.conf.json"
    tauri_conf.write_text(
        "\n".join(
            [
                "{",
                '  "tauri": {',
                '    "security": { "csp": null },',
                '    "allowlist": { "all": true }',
                "  }",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    index_html = tmp_path / "index.html"
    index_html.write_text('<webview src="https://example.com" allowpopups></webview>\n', encoding="utf-8")

    env_file = tmp_path / "release.env"
    env_file.write_text(f"CSC_KEY_PASSWORD={synthetic_csc_pw}\n", encoding="utf-8")

    auditor = ElectronTauriDesktopAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"DESK-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 4
    assert report.risk_score == 100
    assert report.grade == "F"

    for finding in report.findings:
        assert synthetic_csc_pw not in finding.evidence


def test_hardened_electron_tauri_baseline_has_zero_findings(tmp_path: Path) -> None:
    main_ts = tmp_path / "main_safe.ts"
    main_ts.write_text(
        "\n".join(
            [
                "const win = new BrowserWindow({ webPreferences: {",
                "  nodeIntegration: false,",
                "  contextIsolation: true,",
                "  sandbox: true,",
                "  webSecurity: true,",
                "  allowRunningInsecureContent: false,",
                "} });",
                "shell.openExternal('https://docs.example.com');",
                "autoUpdater.setFeedURL({ url: 'https://updates.example.com/app' });",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    tauri_conf = tmp_path / "tauri_hardened.json"
    tauri_conf.write_text(
        '{"tauri": {"security": {"csp": "default-src \'self\'"}}}\n',
        encoding="utf-8",
    )

    auditor = ElectronTauriDesktopAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 2
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No Electron, Tauri, or desktop app sandbox security issues detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    cfg = tmp_path / "tauri.conf.json"
    cfg.write_text('{"security": {"csp": null}}\n', encoding="utf-8")

    auditor = ElectronTauriDesktopAuditor()
    report = auditor.audit_path(cfg)

    assert report.files_scanned == 1
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "DESK-008"

    data = report.to_dict()
    assert data["rule_pack"] == "RT-89"
    assert data["severity_counts"]["CRITICAL"] == 1

    md = report.to_markdown()
    assert "DESK-008" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["ruleId"] == "DESK-008"

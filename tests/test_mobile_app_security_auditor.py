"""Offline pytest suite for RT-62 Mobile App (Android / iOS) Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.mobile_app_security_auditor import (
    MOBILE_RULES,
    MobileAppSecurityAuditor,
    audit_mobile_app,
    redact_evidence,
)


def test_insecure_android_project_triggers_rules(tmp_path: Path) -> None:
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.READ_SMS" />
    <application
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true">
        <provider
            android:name=".SecretsProvider"
            android:exported="true" />
    </application>
</manifest>
""",
        encoding="utf-8",
    )

    gradle = tmp_path / "build.gradle"
    gradle.write_text(
        """
android {
    signingConfigs {
        release {
            storePassword "SuperSecretKeystorePass"
            keyPassword "AnotherSecretKeyPass"
        }
    }
    buildTypes {
        release {
            minifyEnabled false
        }
    }
}
""",
        encoding="utf-8",
    )

    activity = tmp_path / "MainActivity.kt"
    activity.write_text(
        """
class MainActivity {
    fun initWebView() {
        webView.settings.setAllowUniversalAccessFromFileURLs(true)
        webView.settings.mixedContentMode = MIXED_CONTENT_ALWAYS_ALLOW
        val prefs = getSharedPreferences("auth", MODE_WORLD_READABLE)
        Log.d("Auth", "Loaded user token=" + token)
    }
    fun onReceivedSslError(handler: SslErrorHandler) {
        handler.proceed()
    }
}
""",
        encoding="utf-8",
    )

    report = audit_mobile_app(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {
        "MOB-001",
        "MOB-002",
        "MOB-003",
        "MOB-004",
        "MOB-005",
        "MOB-006",
        "MOB-007",
        "MOB-008",
        "MOB-009",
        "MOB-010",
        "MOB-011",
        "MOB-012",
    }
    assert expected.issubset(rule_ids)
    assert report.scanned_files == 3
    assert report.risk_score == 100
    assert report.grade == "F"

    # Ensure signing passwords are redacted in evidence
    for finding in report.findings:
        assert "SuperSecretKeystorePass" not in finding.evidence
        assert "AnotherSecretKeyPass" not in finding.evidence

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "MOB-001" in report.to_markdown()


def test_ios_plist_and_entitlements_rules(tmp_path: Path) -> None:
    plist = tmp_path / "Info.plist"
    plist.write_text(
        """<plist version="1.0">
<dict>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
</dict>
</plist>
""",
        encoding="utf-8",
    )

    entitlements = tmp_path / "App.entitlements"
    entitlements.write_text(
        """<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
""",
        encoding="utf-8",
    )

    swift = tmp_path / "KeychainHelper.swift"
    swift.write_text(
        """
let accessibility = kSecAttrAccessibleAlways
let trust = ServerTrustPolicy(validatesDomainName = false)
""",
        encoding="utf-8",
    )

    report = audit_mobile_app(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert {"MOB-003", "MOB-004", "MOB-008", "MOB-012"}.issubset(rule_ids)
    assert report.scanned_files == 3


def test_hardened_mobile_app_scores_grade_a(tmp_path: Path) -> None:
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application
        android:debuggable="false"
        android:allowBackup="false"
        android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service
            android:name=".SyncService"
            android:exported="false" />
    </application>
</manifest>
""",
        encoding="utf-8",
    )

    gradle = tmp_path / "build.gradle"
    gradle.write_text(
        """
android {
    buildTypes {
        release {
            minifyEnabled true
            shrinkResources true
        }
    }
}
""",
        encoding="utf-8",
    )

    report = audit_mobile_app(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No mobile application security issues detected." in report.to_markdown()


def test_redaction_and_rule_catalog() -> None:
    assert len(MOBILE_RULES) == 12
    redacted = redact_evidence('storePassword "MySecretKeystore99"')
    assert "MySecretKeystore99" not in redacted
    assert "***REDACTED***" in redacted

    redacted_key = redact_evidence('apiKey = "AIzaSyD-EXAMPLE1234567890abcdef"')
    assert "AIzaSyD-EXAMPLE1234567890abcdef" not in redacted_key

    auditor = MobileAppSecurityAuditor()
    findings = auditor.audit_content("webView.addJavascriptInterface(bridge, 'App')\n", "Web.kt")
    assert len(findings) == 1
    assert findings[0].rule_id == "MOB-005"

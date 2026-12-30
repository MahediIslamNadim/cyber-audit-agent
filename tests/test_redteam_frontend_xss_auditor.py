"""Unit tests for RT-25 Frontend, JS/TS & Template XSS / DOM-Injection Security Auditor."""

from pathlib import Path

from redteam_frontend_xss_auditor import (
    audit_frontend_directory,
    scan_frontend_source,
)


def test_detects_all_six_xss_and_dom_rule_families():
    vulnerable_js = """
    function renderUser(bio, nextUrl, jwt) {
        document.getElementById("bio").innerHTML = bio;
        eval("console.log(" + bio + ")");
        window.location.href = nextUrl;
        window.opener.postMessage({ jwt }, "*");
        window.addEventListener("message", (evt) => {
            console.log(evt.data);
        });
        localStorage.setItem("access_token", jwt);
    }
    """
    findings = scan_frontend_source(vulnerable_js, file_path="app.js")
    rule_ids = {f.rule_id for f in findings}

    assert "XSS-001" in rule_ids
    assert "XSS-002" in rule_ids
    assert "XSS-004" in rule_ids
    assert "XSS-005" in rule_ids
    assert "XSS-006" in rule_ids

    # Both wildcard postMessage and missing origin check should be flagged under XSS-005
    xss005_titles = [f.title for f in findings if f.rule_id == "XSS-005"]
    assert len(xss005_titles) == 2


def test_detects_template_unescaping_and_reverse_tabnabbing():
    vulnerable_html = """
    {% autoescape false %}
    <div class="card">{{ user_comment | safe }}</div>
    <a href="javascript:alert(1)">Click</a>
    <a href="https://external.example.com" target="_blank">External</a>
    <a href="https://safe.example.com" target="_blank" rel="noopener noreferrer">Safe</a>
    """
    findings = scan_frontend_source(vulnerable_html, file_path="dashboard.html")
    rule_ids = [f.rule_id for f in findings]

    assert rule_ids.count("XSS-003") == 2
    assert "XSS-004" in rule_ids
    # Only the link missing rel="noopener noreferrer" should trigger XSS-006
    assert rule_ids.count("XSS-006") == 1


def test_safe_code_produces_zero_false_positives():
    safe_ts = """
    // innerHTML = userInput (comment should be ignored)
    export function renderSafe(el: HTMLElement, text: string) {
        el.textContent = text;
        window.location.href = "/dashboard";
        window.parent.postMessage({ ok: true }, "https://app.example.com");
        window.addEventListener("message", (event) => {
            if (event.origin !== "https://app.example.com") return;
            console.log(event.data);
        });
        localStorage.setItem("theme", "dark");
    }
    """
    findings = scan_frontend_source(safe_ts, file_path="safe.ts")
    assert findings == []


def test_directory_audit_scoring_ignored_dirs_and_oversized_guard(tmp_path: Path):
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "index.html").write_text(
        "<div>{{ bio | safe }}</div>\n", encoding="utf-8"
    )
    (tmp_path / "static").mkdir()
    (tmp_path / "static" / "main.jsx").write_text(
        "const C = ({ html }) => <div dangerouslySetInnerHTML={{ __html: html }} />;\n",
        encoding="utf-8",
    )
    # Ignored directory should not be scanned
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text(
        "eval('1+1');\n", encoding="utf-8"
    )
    # Oversized file should be skipped with an error entry
    (tmp_path / "static" / "huge.js").write_text("a" * 2048, encoding="utf-8")

    report = audit_frontend_directory(tmp_path, max_file_bytes=1024)

    assert report.scanned_files == 2
    assert len(report.errors) == 1
    assert "Skipped oversized file" in report.errors[0]
    counts = report.severity_counts()
    assert counts["CRITICAL"] == 1
    assert counts["HIGH"] == 1
    assert report.xss_score == 68
    assert report.risk_grade == "C"

    md = report.to_markdown()
    assert "XSS-001" in md
    assert "XSS-003" in md
    assert report.to_dict()["xss_score"] == 68


def test_missing_target_path_reports_error_gracefully(tmp_path: Path):
    missing = tmp_path / "does_not_exist"
    report = audit_frontend_directory(missing)
    assert report.scanned_files == 0
    assert report.xss_score == 100
    assert report.risk_grade == "A"
    assert len(report.errors) == 1

"""Unit tests for RT-33 XML/XXE, SSTI & Parser Security Auditor."""

from pathlib import Path

from redteam_parser_ssti_auditor import (
    audit_parser_ssti_directory,
    scan_parser_ssti_source,
)


def test_detects_all_six_parser_and_ssti_rules():
    vulnerable_py = """
    import csv
    import xml.etree.ElementTree as ET
    from lxml import etree
    from flask import render_template_string

    def handle_all(user_tpl, username, tree, ldap_conn, out_file):
        parser = etree.XMLParser(load_dtd=True, resolve_entities=True)
        html = render_template_string(user_tpl)
        nodes = tree.xpath(f"//user[@name='{username}']")
        ldap_conn.search_s("dc=example,dc=com", 2, f"(uid={username})")
        writer = csv.writer(out_file)
        return parser, html, nodes, writer
    """
    findings = scan_parser_ssti_source(vulnerable_py, file_path="parsers.py")
    rule_ids = {f.rule_id for f in findings}

    assert "PRS-001" in rule_ids
    assert "PRS-002" in rule_ids
    assert "PRS-003" in rule_ids
    assert "PRS-004" in rule_ids
    assert "PRS-005" in rule_ids
    assert "PRS-006" in rule_ids


def test_hardened_parsers_and_templates_produce_zero_findings():
    hardened_py = """
    import csv
    import defusedxml.ElementTree as ET
    from ldap3.utils.conv import escape_filter_chars
    from flask import render_template_string

    # render_template_string(user_input) (comment ignored)
    def sanitize_csv(val: str) -> str:
        return "'" + val if val.startswith(("=", "+", "-", "@")) else val

    def handle_safely(username, tree, ldap_conn, out_file):
        html = render_template_string("<h1>Hello {{ name }}</h1>", name=username)
        nodes = tree.xpath("//user[@name=$u]", u=username)
        safe_u = escape_filter_chars(username)
        ldap_conn.search("dc=example,dc=com", f"(uid={safe_u})")
        writer = csv.writer(out_file)
        writer.writerow([sanitize_csv(username)])
        return html, nodes
    """
    assert scan_parser_ssti_source(hardened_py, file_path="safe_parsers.py") == []


def test_directory_audit_scoring_ignored_dirs_and_oversized_guard(tmp_path: Path):
    (tmp_path / "tpl.py").write_text(
        "import jinja2\ndef r(s):\n    return jinja2.Template(s).render()\n",
        encoding="utf-8",
    )
    (tmp_path / "xml_api.js").write_text(
        "const doc = libxml.parseXmlString(body, { noent: true });\n",
        encoding="utf-8",
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text(
        "ejs.render(userTpl);\n", encoding="utf-8"
    )
    (tmp_path / "huge.py").write_text("x" * 2048, encoding="utf-8")

    report = audit_parser_ssti_directory(tmp_path, max_file_bytes=1024)
    assert report.scanned_files == 2
    assert len(report.errors) == 1
    assert "Skipped oversized file" in report.errors[0]
    counts = report.severity_counts()
    assert counts["CRITICAL"] == 2
    assert report.posture_score == 56
    assert report.risk_grade == "D"
    assert "PRS-002" in report.to_markdown()
    assert report.to_dict()["posture_score"] == 56


def test_missing_target_path_reports_error_cleanly(tmp_path: Path):
    report = audit_parser_ssti_directory(tmp_path / "does_not_exist")
    assert report.scanned_files == 0
    assert report.posture_score == 100
    assert report.risk_grade == "A"
    assert len(report.errors) == 1

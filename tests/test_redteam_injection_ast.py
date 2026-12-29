from pathlib import Path

from redteam_injection_ast import (
    audit_injection_path,
    audit_python_injection_source,
)


def test_detects_cmdi_deserialization_eval_ssrf_ssti_xxe_and_tar_slip():
    vuln_code = '''
import os
import pickle
import subprocess
import tarfile
import yaml
import requests
import jinja2
import xml.etree.ElementTree as ET

def dangerous(cmd, blob, raw_yaml, url, tmpl, xml_body, tf):
    os.system(cmd)
    subprocess.run(cmd, shell=True)
    pickle.loads(blob)
    yaml.load(raw_yaml)
    eval(cmd)
    requests.get(url, verify=False)
    jinja2.Template(tmpl).render()
    ET.fromstring(xml_body)
    tf.extractall("/tmp/out")
'''
    findings = audit_python_injection_source(vuln_code, source="vuln.py")
    ids = {f.rule_id for f in findings}
    assert {"INJ-001", "INJ-002", "INJ-003", "INJ-004", "INJ-005", "INJ-006"}.issubset(ids)
    assert any(f.severity == "CRITICAL" for f in findings)


def test_safe_implementations_produce_zero_findings():
    safe_code = '''
import ast
import json
import subprocess
import tarfile
import yaml
import requests

def safe(raw_json, raw_yaml, tf):
    subprocess.run(["ls", "-la"], shell=False, check=True)
    json.loads(raw_json)
    yaml.safe_load(raw_yaml)
    yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    ast.literal_eval("1 + 2")
    requests.get("https://api.github.com/zen", timeout=5)
    tf.extractall("/tmp/safe", filter="data")
'''
    assert audit_python_injection_source(safe_code, source="safe.py") == []


def test_audit_injection_path_directory_and_missing(tmp_path: Path):
    (tmp_path / "runner.py").write_text(
        'import os\ndef go(x): os.popen(x)\n',
        encoding="utf-8",
    )
    report = audit_injection_path(tmp_path)
    assert report.files_scanned == 1
    assert report.injection_score == 75
    assert report.risk_grade == "B"
    assert report.to_dict()["severity_counts"]["CRITICAL"] == 1

    missing = audit_injection_path("/nonexistent/injection/audit/dir")
    assert missing.files_scanned == 0
    assert len(missing.errors) == 1

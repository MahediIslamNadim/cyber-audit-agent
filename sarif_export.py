from typing import Any, Dict, List

SARIF_LEVEL_MAP = {
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def build_sarif_report(issues: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Builds an industry-standard SARIF 2.1.0 report from deduplicated bug_issues.
    Compatible with GitHub Code Scanning, VS Code SARIF Viewer, and enterprise SIEMs.
    """
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for issue in issues:
        if issue.get("status") == "false_positive":
            continue

        rule_id = f"CYBER-AGENT-{issue.get('fingerprint', str(issue.get('id', '0')))[:10].upper()}"
        severity = str(issue.get("severity", "MEDIUM")).upper()
        level = SARIF_LEVEL_MAP.get(severity, "warning")

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": issue.get("title", "SecurityFinding")[:80],
                "shortDescription": {"text": issue.get("title", "Security Finding")},
                "fullDescription": {"text": issue.get("description", "")},
                "help": {
                    "text": issue.get("remediation", "Apply defensive remediation."),
                },
                "properties": {
                    "category": issue.get("category", "Security"),
                    "severity": severity,
                },
            }

        uri = (issue.get("file_path") or "vps-server").lstrip("./")
        line_num = max(1, int(issue.get("line_number") or 1))

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": f"{issue.get('title', '')}: {issue.get('description', '')}",
                },
                "fingerprints": {
                    "primaryLocationLineHash": issue.get("fingerprint", ""),
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": line_num},
                        }
                    }
                ],
                "properties": {
                    "status": issue.get("status", "open"),
                    "occurrences": issue.get("occurrences", 1),
                    "first_seen_at": issue.get("first_seen_at", ""),
                    "last_seen_at": issue.get("last_seen_at", ""),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Cybersecurity Multi-Agent Audit Platform",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/MahediIslamNadim/cyber-audit-agent",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }

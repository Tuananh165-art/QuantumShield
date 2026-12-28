#!/usr/bin/env python3
"""Render redacted Gitleaks and SARIF findings as CI CSV, JSON and HTML."""

from __future__ import annotations

import csv
import html
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


FIELDS = ("tool", "rule_id", "severity", "title", "file", "line", "message")
SEVERITIES = {"critical", "high", "medium", "low", "warning", "note", "error"}


def clean(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value).replace("\x00", "")[:8000]


def safe_csv_cell(value: str) -> str:
    # Findings can contain attacker-controlled filenames or messages.
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def severity_for_sarif(result: dict[str, Any], rule: dict[str, Any]) -> str:
    properties = result.get("properties") or {}
    rule_properties = rule.get("properties") or {}
    value = properties.get("security-severity", rule_properties.get("security-severity"))
    if value is not None:
        try:
            score = float(value)
        except (TypeError, ValueError):
            score = -1
        if score >= 9:
            return "CRITICAL"
        if score >= 7:
            return "HIGH"
        if score >= 4:
            return "MEDIUM"
        if score >= 0:
            return "LOW"

    for source in (properties, rule_properties):
        tags = source.get("tags", [])
        if isinstance(tags, str):
            tags = [tags]
        for tag in tags:
            normalized = clean(tag).upper()
            if normalized in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                return normalized

    level = clean(result.get("level") or "warning").upper()
    return level if level.lower() in SEVERITIES else "UNKNOWN"


def sarif_findings(path: Path) -> tuple[list[dict[str, str]], str]:
    document = json.loads(path.read_text(encoding="utf-8"))
    findings: list[dict[str, str]] = []
    tool_names: list[str] = []
    for run in document.get("runs", []):
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool = clean(driver.get("name") or path.stem)
        tool_names.append(tool)
        rules = {clean(rule.get("id")): rule for rule in driver.get("rules", [])}
        for result in run.get("results", []):
            rule_id = clean(result.get("ruleId"))
            rule = rules.get(rule_id, {})
            title = clean(
                rule.get("name")
                or ((rule.get("shortDescription") or {}).get("text"))
                or rule_id
            )
            message = clean((result.get("message") or {}).get("text"))
            locations = result.get("locations") or []
            file_name = ""
            line = ""
            if locations:
                physical = locations[0].get("physicalLocation") or {}
                artifact = physical.get("artifactLocation") or {}
                region = physical.get("region") or {}
                file_name = clean(artifact.get("uri") or artifact.get("uriBaseId"))
                line = clean(region.get("startLine"))
            findings.append({
                "tool": tool,
                "rule_id": rule_id,
                "severity": severity_for_sarif(result, rule),
                "title": title,
                "file": file_name,
                "line": line,
                "message": message,
            })
    return findings, ", ".join(sorted(set(tool_names))) or path.stem


def gitleaks_findings(path: Path) -> list[dict[str, str]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(document, dict):
        document = document.get("findings", [])
    if not isinstance(document, list):
        raise ValueError("Gitleaks JSON report is not a list")

    findings = []
    for item in document:
        if not isinstance(item, dict):
            continue
        # Deliberately never read Secret, Match, or any other value-bearing field.
        findings.append({
            "tool": "Gitleaks",
            "rule_id": clean(item.get("RuleID") or item.get("ruleID")),
            "severity": "SECRET DETECTED",
            "title": clean(item.get("Description") or item.get("RuleID") or "Potential secret"),
            "file": clean(item.get("File") or item.get("file")),
            "line": clean(item.get("StartLine") or item.get("startLine")),
            "message": "Potential secret detected; secret content is intentionally omitted.",
        })
    return findings


def render_html(findings: list[dict[str, str]], reports: list[str], commit: str, run_id: str) -> str:
    counts = Counter(item["severity"] for item in findings)
    cards = "".join(
        f'<li><strong>{html.escape(severity)}</strong>: {count}</li>'
        for severity, count in sorted(counts.items())
    ) or "<li>No findings were present in machine-readable reports.</li>"
    rows = "".join(
        "<tr>" + "".join(f"<td>{html.escape(item[field])}</td>" for field in FIELDS) + "</tr>"
        for item in findings
    ) or '<tr><td colspan="7">No findings were present in machine-readable reports.</td></tr>'
    report_list = "".join(f"<li>{html.escape(name)}</li>" for name in reports) or "<li>No scanner report file was produced.</li>"
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>QuantumShield CI security report</title>
<style>body{{font:15px system-ui,sans-serif;margin:2rem;color:#172033}}h1{{margin-bottom:.25rem}}.meta{{color:#526078}}table{{border-collapse:collapse;width:100%;margin-top:1rem}}th,td{{border:1px solid #ccd5e1;padding:.55rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#eef3f9}}code{{font-family:ui-monospace,monospace}}.notice{{background:#fff5d8;border:1px solid #e6c766;padding:.8rem}}</style></head>
<body><h1>QuantumShield — Báo cáo bảo mật CI</h1>
<p class="meta">Commit <code>{html.escape(commit)}</code> · GitHub Actions run <code>{html.escape(run_id)}</code> · Tạo lúc {html.escape(datetime.now(timezone.utc).isoformat())}</p>
<div class="notice">Báo cáo chỉ chứa metadata phát hiện và đường dẫn/dòng mã. Nội dung secret không được đưa vào báo cáo. Kết quả chỉ bao gồm scanner đã tạo report.</div>
<h2>Tổng quan</h2><p>Tổng phát hiện: <strong>{len(findings)}</strong></p><ul>{cards}</ul>
<h2>Report đầu vào</h2><ul>{report_list}</ul>
<h2>Chi tiết phát hiện</h2><table><thead><tr>{''.join(f'<th>{html.escape(field)}</th>' for field in FIELDS)}</tr></thead><tbody>{rows}</tbody></table>
</body></html>
"""


def main() -> int:
    output_dir = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("REPORT_DIR", "security-reports"))
    output_dir.mkdir(parents=True, exist_ok=True)
    findings: list[dict[str, str]] = []
    reports: list[str] = []
    errors: list[str] = []

    for path in sorted(output_dir.glob("*.sarif")):
        try:
            items, _tool = sarif_findings(path)
            findings.extend(items)
            reports.append(path.name)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"{path.name}: {type(exc).__name__}")
    gitleaks_path = output_dir / "gitleaks.json"
    if gitleaks_path.exists():
        try:
            findings.extend(gitleaks_findings(gitleaks_path))
            reports.append(gitleaks_path.name)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"{gitleaks_path.name}: {type(exc).__name__}")

    findings.sort(key=lambda item: (item["tool"], item["severity"], item["file"], item["line"], item["rule_id"]))
    commit = clean(os.environ.get("GITHUB_SHA", "local"))
    run_id = clean(os.environ.get("GITHUB_RUN_ID", "local"))
    summary = {
        "schema": "quantumshield.ci-security-summary.v1",
        "commit": commit,
        "run_id": run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "report_files": reports,
        "finding_count": len(findings),
        "severity_counts": dict(sorted(Counter(item["severity"] for item in findings).items())),
        "parse_errors": errors,
        "findings": findings,
        "secret_values_included": False,
    }
    (output_dir / "security-summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (output_dir / "security-findings.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows({field: safe_csv_cell(item.get(field, "")) for field in FIELDS} for item in findings)
    (output_dir / "security-report.html").write_text(render_html(findings, reports, commit, run_id), encoding="utf-8")

    if errors:
        print("Some scanner reports could not be parsed: " + ", ".join(errors), file=sys.stderr)
        return 1

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        lines = [
            "## QuantumShield CI security report",
            f"- Commit: `{commit}`",
            f"- Machine-readable reports: {', '.join(f'`{name}`' for name in reports) or 'none produced'}",
            f"- Findings: **{len(findings)}**",
            "- Downloads: `security-report.html`, `security-findings.csv`, `security-summary.json` in the uploaded artifact.",
            "- Gitleaks secret values are omitted; a zero count only covers reports actually produced.",
            "",
        ]
        Path(step_summary).open("a", encoding="utf-8").write("\n".join(lines))
    print(f"Rendered {len(findings)} finding(s) from {len(reports)} report file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

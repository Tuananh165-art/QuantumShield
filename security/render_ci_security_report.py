#!/usr/bin/env python3
"""Render redacted Gitleaks and SARIF findings as CI CSV, JSON and HTML."""

from __future__ import annotations

import csv
import argparse
import html
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


FIELDS = ("scope", "tool", "rule_id", "severity", "title", "file", "line", "message")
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


def sanitize_gitleaks_report(path: Path, destination: Path) -> None:
    """Replace scanner output with an allowlisted, value-free JSON shape."""
    document = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(document, dict):
        document = document.get("findings", [])
    if not isinstance(document, list):
        raise ValueError("Gitleaks JSON report is not a list")
    sanitized = []
    for item in document:
        if not isinstance(item, dict):
            continue
        sanitized.append({
            "RuleID": clean(item.get("RuleID") or item.get("ruleID")),
            "Description": clean(item.get("Description") or item.get("RuleID") or "Potential secret"),
            "File": clean(item.get("File") or item.get("file")),
            "StartLine": clean(item.get("StartLine") or item.get("startLine")),
            "EndLine": clean(item.get("EndLine") or item.get("endLine")),
        })
    destination.write_text(json.dumps(sanitized, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def render_html(
    findings: list[dict[str, str]],
    reports: list[str],
    commit: str,
    run_id: str,
    classification: str,
    controls: list[dict[str, str]],
) -> str:
    counts = Counter(item["severity"] for item in findings)
    cards = "".join(
        f'<li><strong>{html.escape(severity)}</strong>: {count}</li>'
        for severity, count in sorted(counts.items())
    ) or "<li>No findings were present in machine-readable reports.</li>"
    rows = "".join(
        "<tr>" + "".join(f"<td>{html.escape(item[field])}</td>" for field in FIELDS) + "</tr>"
        for item in findings
    ) or f'<tr><td colspan="{len(FIELDS)}">No findings were present in machine-readable reports.</td></tr>'
    report_list = "".join(f"<li>{html.escape(name)}</li>" for name in reports) or "<li>No scanner report file was produced.</li>"
    control_rows = "".join(
        "<tr>" + "".join(f"<td>{html.escape(item.get(field, ''))}</td>" for field in ("id", "status", "expected", "finding_count")) + "</tr>"
        for item in controls
    )
    control_section = (
        "<h2>Kiểm tra positive-control tổng hợp</h2><table><thead><tr>"
        "<th>Kiểm tra</th><th>Kết quả</th><th>Kỳ vọng</th><th>Số phát hiện</th>"
        f"</tr></thead><tbody>{control_rows}</tbody></table>"
        if controls
        else ""
    )
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>QuantumShield CI security report</title>
<style>body{{font:15px system-ui,sans-serif;margin:2rem;color:#172033}}h1{{margin-bottom:.25rem}}.meta{{color:#526078}}table{{border-collapse:collapse;width:100%;margin-top:1rem}}th,td{{border:1px solid #ccd5e1;padding:.55rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#eef3f9}}code{{font-family:ui-monospace,monospace}}.notice{{background:#fff5d8;border:1px solid #e6c766;padding:.8rem}}</style></head>
<body><h1>QuantumShield — Báo cáo bảo mật CI</h1>
<p class="meta">Commit <code>{html.escape(commit)}</code> · GitHub Actions run <code>{html.escape(run_id)}</code> · Tạo lúc {html.escape(datetime.now(timezone.utc).isoformat())}</p>
<div class="notice"><strong>Phạm vi: {html.escape(classification)}</strong><br>Báo cáo chỉ chứa metadata phát hiện và đường dẫn/dòng mã. Nội dung secret không được đưa vào báo cáo. Kết quả chỉ bao gồm scanner đã tạo report.</div>
<h2>Tổng quan</h2><p>Tổng phát hiện: <strong>{len(findings)}</strong></p><ul>{cards}</ul>
<h2>Report đầu vào</h2><ul>{report_list}</ul>
{control_section}
<h2>Chi tiết phát hiện</h2><table><thead><tr>{''.join(f'<th>{html.escape(field)}</th>' for field in FIELDS)}</tr></thead><tbody>{rows}</tbody></table>
</body></html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output_dir",
        nargs="?",
        default=os.environ.get("REPORT_DIR", "security-reports"),
    )
    parser.add_argument(
        "--classification",
        default="ACTUAL CI SCAN — repository, dependencies, IaC and built images",
        help="scope label shown in JSON, CSV and HTML reports",
    )
    parser.add_argument(
        "--gitleaks-input",
        type=Path,
        help="raw Gitleaks JSON location, kept outside the upload directory until sanitized",
    )
    args = parser.parse_args()
    output_dir = Path(args.output_dir)
    classification = clean(args.classification)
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
    gitleaks_input = args.gitleaks_input or (output_dir / "gitleaks.json")
    gitleaks_output = output_dir / "gitleaks.json"
    if gitleaks_input.exists():
        try:
            findings.extend(gitleaks_findings(gitleaks_input))
            sanitize_gitleaks_report(gitleaks_input, gitleaks_output)
            if gitleaks_input.resolve() != gitleaks_output.resolve():
                gitleaks_input.unlink(missing_ok=True)
            reports.append(gitleaks_output.name)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            if gitleaks_input.resolve() != gitleaks_output.resolve():
                gitleaks_input.unlink(missing_ok=True)
            errors.append(f"{gitleaks_input.name}: {type(exc).__name__}")

    controls: list[dict[str, str]] = []
    controls_path = output_dir / "demo-control-summary.json"
    if controls_path.exists():
        try:
            controls_document = json.loads(controls_path.read_text(encoding="utf-8"))
            raw_controls = controls_document.get("controls", [])
            if not isinstance(raw_controls, list):
                raise ValueError("positive-control list is invalid")
            controls = [
                {key: clean(item.get(key)) for key in ("id", "status", "expected", "finding_count")}
                for item in raw_controls
                if isinstance(item, dict)
            ]
            reports.append(controls_path.name)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"{controls_path.name}: {type(exc).__name__}")

    for finding in findings:
        finding["scope"] = classification
    findings.sort(key=lambda item: (item["tool"], item["severity"], item["file"], item["line"], item["rule_id"]))
    commit = clean(os.environ.get("GITHUB_SHA", "local"))
    run_id = clean(os.environ.get("GITHUB_RUN_ID", "local"))
    summary = {
        "schema": "quantumshield.ci-security-summary.v1",
        "classification": classification,
        "commit": commit,
        "run_id": run_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "report_files": reports,
        "finding_count": len(findings),
        "severity_counts": dict(sorted(Counter(item["severity"] for item in findings).items())),
        "positive_controls": controls,
        "parse_errors": errors,
        "findings": findings,
        "secret_values_included": False,
    }
    (output_dir / "security-summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (output_dir / "security-findings.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows({field: safe_csv_cell(item.get(field, "")) for field in FIELDS} for item in findings)
    (output_dir / "security-report.html").write_text(
        render_html(findings, reports, commit, run_id, classification, controls),
        encoding="utf-8",
    )

    if errors:
        print("Some scanner reports could not be parsed: " + ", ".join(errors), file=sys.stderr)
        return 1

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        lines = [
            "## QuantumShield CI security report",
            f"- Scope: **{classification}**",
            f"- Commit: `{commit}`",
            f"- Machine-readable reports: {', '.join(f'`{name}`' for name in reports) or 'none produced'}",
            f"- Findings: **{len(findings)}**",
            "- Downloads: `security-report.html`, `security-findings.csv`, `security-summary.json` in the uploaded artifact.",
            "- Gitleaks secret values are omitted; a zero count only covers reports actually produced.",
            "",
        ]
        if controls:
            lines.extend([
                "### Synthetic positive-controls (separate from product findings)",
                *[
                    f"- `{item['id']}`: **{item['status']}**, {item['finding_count']} finding(s)"
                    for item in controls
                ],
                "",
            ])
        Path(step_summary).open("a", encoding="utf-8").write("\n".join(lines))
    print(f"Rendered {len(findings)} finding(s) from {len(reports)} report file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

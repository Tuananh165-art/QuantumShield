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


FIELDS = (
    "scope",
    "tool",
    "rule_id",
    "severity",
    "severity_label_vi",
    "severity_rank",
    "title",
    "file",
    "line",
    "message",
)
SEVERITIES = {"critical", "high", "medium", "low", "warning", "note", "error"}
SEVERITY_PRESENTATION = {
    "SECRET DETECTED": (1, "Secret nghi vấn", "critical"),
    "CRITICAL": (1, "Nghiêm trọng", "critical"),
    "HIGH": (2, "Cao", "serious"),
    "ERROR": (2, "Mức lỗi", "serious"),
    "MEDIUM": (3, "Trung bình", "warning"),
    "WARNING": (3, "Cảnh báo", "warning"),
    "LOW": (4, "Thấp", "info"),
    "NOTE": (5, "Thông tin", "info"),
    "UNKNOWN": (6, "Chưa phân loại", "neutral"),
}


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


def severity_presentation(severity: str) -> tuple[int, str, str]:
    """Return a stable sort rank, Vietnamese label and safe CSS class."""
    return SEVERITY_PRESENTATION.get(clean(severity).upper(), (6, "Chưa phân loại", "neutral"))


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
    groups = (
        ("critical", "Nghiêm trọng", "CRITICAL · SECRET DETECTED", ("CRITICAL", "SECRET DETECTED")),
        ("serious", "Cao / mức lỗi", "HIGH · ERROR", ("HIGH", "ERROR")),
        ("warning", "Trung bình / cảnh báo", "MEDIUM · WARNING", ("MEDIUM", "WARNING")),
        ("info", "Thấp / thông tin", "LOW · NOTE", ("LOW", "NOTE")),
        ("neutral", "Chưa phân loại", "UNKNOWN", ("UNKNOWN",)),
    )
    cards = "".join(
        f'<article class="count-card {css_class}"><div class="count-label">{html.escape(label)}</div>'
        f'<strong class="count-value">{sum(counts.get(level, 0) for level in levels)}</strong>'
        f'<div class="count-detail">{html.escape(detail)}</div></article>'
        for css_class, label, detail, levels in groups
    )
    rows = "".join(
        "<tr>"
        f'<td>{html.escape(item["scope"])}</td>'
        f'<td>{html.escape(item["tool"])}</td>'
        f'<td><span class="severity {severity_presentation(item["severity"])[2]}">'
        f'<span aria-hidden="true">●</span> {html.escape(item["severity_label_vi"])} '
        f'<small>({html.escape(item["severity"])})</small></span></td>'
        f'<td>{html.escape(item["rule_id"])}</td>'
        f'<td>{html.escape(item["title"])}</td>'
        f'<td>{html.escape(item["file"])}</td>'
        f'<td class="numeric">{html.escape(item["line"])}</td>'
        f'<td>{html.escape(item["message"])}</td>'
        "</tr>"
        for item in findings
    ) or '<tr><td colspan="8" class="empty">Không có phát hiện trong các báo cáo máy đọc được đã tạo.</td></tr>'
    report_list = "".join(f"<li>{html.escape(name)}</li>" for name in reports) or "<li>Chưa có report scanner nào được tạo.</li>"
    control_rows_list = []
    for item in controls:
        status = clean(item.get("status")).lower()
        if status in {"passed", "pass", "success"}:
            status_class, status_label = "good", "✓ ĐẠT"
        elif status in {"failed", "fail", "error"}:
            status_class, status_label = "critical", "✕ KHÔNG ĐẠT"
        else:
            status_class, status_label = "warning", "! CẦN XEM"
        control_rows_list.append(
            "<tr>"
            f'<td>{html.escape(item.get("id", ""))}</td>'
            f'<td><span class="severity {status_class}">{status_label} '
            f'<small>({html.escape(item.get("status", ""))})</small></span></td>'
            f'<td>{html.escape(item.get("expected", ""))}</td>'
            f'<td class="numeric">{html.escape(item.get("finding_count", ""))}</td>'
            "</tr>"
        )
    control_rows = "".join(control_rows_list)
    control_section = (
        "<h2>Kiểm tra positive-control tổng hợp</h2><table><thead><tr>"
        "<th>Kiểm tra</th><th>Kết quả</th><th>Kỳ vọng</th><th>Số phát hiện</th>"
        f"</tr></thead><tbody>{control_rows}</tbody></table>"
        if controls
        else ""
    )
    if not reports:
        overall_class = "neutral"
        overall_label = "CHƯA ĐỦ DỮ LIỆU"
        overall_message = "Không có report đầu vào; chưa thể kết luận kết quả scan."
    elif not findings:
        overall_class = "good"
        overall_label = "KHÔNG CÓ PHÁT HIỆN"
        overall_message = "Không phát hiện trong các report đã tạo và liệt kê bên dưới."
    else:
        highest = min(findings, key=lambda item: int(item["severity_rank"]))
        overall_class = severity_presentation(highest["severity"])[2]
        overall_label = "CÓ PHÁT HIỆN"
        overall_message = (
            f'{len(findings)} phát hiện; mức cao nhất: {highest["severity_label_vi"]} '
            f'({highest["severity"]}). Xem phạm vi và chi tiết trước khi kết luận.'
        )
    overall = (
        f'<section class="overall {overall_class}" role="status">'
        f'<span class="overall-mark" aria-hidden="true">●</span> '
        f'<div><strong>{html.escape(overall_label)}</strong>'
        f'<p>{html.escape(overall_message)}</p></div></section>'
    )
    return f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>QuantumShield CI security report</title>
<style>
:root{{--page:#f4f7fb;--surface:#fff;--ink:#172033;--muted:#526078;--line:#d7dfeb;--good:#0ca30c;--warning:#fab219;--serious:#ec835a;--critical:#d03b3b;--info:#2a78d6;--neutral:#64748b}}
*{{box-sizing:border-box}}
body{{font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:var(--page);color:var(--ink)}}
main{{max-width:1440px;margin:0 auto;padding:28px}}
h1{{margin:0 0 .25rem;font-size:1.8rem}}h2{{margin:1.8rem 0 .65rem;font-size:1.2rem}}
.meta{{color:var(--muted);margin:.25rem 0 1.2rem}}code{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}}
.hero{{background:linear-gradient(120deg,#172b4d,#254c79);color:#fff;padding:1.4rem 1.6rem;border-radius:14px;box-shadow:0 5px 18px #1720331a}}.hero .meta{{color:#dbe7f7}}
.notice{{background:#fff8e6;border:1px solid #e4c56e;border-left:5px solid var(--warning);border-radius:10px;padding:.9rem 1rem;margin:1rem 0}}
.overall{{display:flex;gap:.85rem;align-items:flex-start;padding:1rem;border:1px solid;border-left-width:6px;border-radius:10px;background:var(--surface);margin:1rem 0}}.overall p{{margin:.2rem 0 0}}.overall-mark{{font-size:1.15rem}}
.good{{--tone:var(--good);--wash:#edf8ed;--tone-ink:#145214}}.warning{{--tone:var(--warning);--wash:#fff8e6;--tone-ink:#624100}}.serious{{--tone:var(--serious);--wash:#fff1eb;--tone-ink:#71351e}}.critical{{--tone:var(--critical);--wash:#fff0ef;--tone-ink:#7b2020}}.info{{--tone:var(--info);--wash:#edf5ff;--tone-ink:#194b83}}.neutral{{--tone:var(--neutral);--wash:#f1f4f8;--tone-ink:#3d4a5c}}
.overall.good,.overall.warning,.overall.serious,.overall.critical,.overall.info,.overall.neutral{{border-color:var(--tone);background:var(--wash);color:var(--tone-ink)}}
.summary-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.75rem;margin:1rem 0}}.count-card{{background:var(--wash);border:1px solid var(--tone);border-top:4px solid var(--tone);border-radius:10px;padding:.85rem 1rem}}.count-label{{font-weight:700}}.count-value{{display:block;font-size:2rem;line-height:1.15;font-variant-numeric:tabular-nums;color:var(--tone-ink)}}.count-detail{{font-size:.78rem;color:var(--muted);overflow-wrap:anywhere}}
.table-wrap{{overflow-x:auto;background:var(--surface);border:1px solid var(--line);border-radius:10px}}table{{border-collapse:collapse;width:100%;min-width:900px}}th,td{{border-bottom:1px solid var(--line);padding:.65rem .7rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#eaf0f7;color:#26364c;position:sticky;top:0}}tbody tr:nth-child(even){{background:#f8fafd}}tbody tr:hover{{background:#eef5fc}}
.numeric{{font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}}.severity{{display:inline-flex;gap:.25rem;align-items:center;border:1px solid var(--tone);border-left-width:4px;border-radius:999px;background:var(--wash);color:var(--tone-ink);padding:.16rem .5rem;font-weight:700;white-space:nowrap}}.severity small{{font-size:.68rem;font-weight:500;color:var(--muted)}}.empty{{text-align:center;color:var(--muted);padding:1.4rem}}.section-note{{color:var(--muted);font-size:.9rem}}
@media(max-width:700px){{main{{padding:14px}}h1{{font-size:1.4rem}}}}
@media print{{body{{background:#fff}}main{{max-width:none;padding:0}}.hero{{box-shadow:none}}.count-card,table,.overall,.notice{{break-inside:avoid}}}}
</style></head>
<body>
<main><header class="hero"><h1>QuantumShield — Báo cáo bảo mật CI</h1>
<p class="meta">Commit <code>{html.escape(commit)}</code> · GitHub Actions run <code>{html.escape(run_id)}</code> · Tạo lúc {html.escape(datetime.now(timezone.utc).isoformat())}</p></header>
<div class="notice"><strong>Phạm vi: {html.escape(classification)}</strong><br>Báo cáo chỉ chứa metadata phát hiện và đường dẫn/dòng mã. Nội dung secret không được đưa vào báo cáo. Kết quả chỉ bao gồm scanner đã tạo report.</div>
{overall}
<h2>Tổng quan theo mức độ</h2><p>Tổng phát hiện: <strong>{len(findings)}</strong>. Màu luôn đi kèm nhãn chữ để dễ đọc và không phụ thuộc riêng vào màu sắc.</p><section class="summary-grid" aria-label="Số phát hiện theo mức độ">{cards}</section>
<h2>Report đầu vào</h2><ul>{report_list}</ul>
{control_section}
<h2>Chi tiết phát hiện</h2><p class="section-note">Bảng sắp xếp mức nghiêm trọng cao nhất trước. Tệp CSV có thêm nhãn tiếng Việt và thứ hạng số để lọc/sắp xếp.</p>
<div class="table-wrap"><table><thead><tr><th>Phạm vi</th><th>Công cụ</th><th>Mức độ</th><th>Rule ID</th><th>Phát hiện</th><th>Tệp</th><th>Dòng</th><th>Thông điệp</th></tr></thead><tbody>{rows}</tbody></table></div>
</main>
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
        rank, severity_label, _css_class = severity_presentation(finding["severity"])
        finding["severity_rank"] = str(rank)
        finding["severity_label_vi"] = severity_label
    findings.sort(key=lambda item: (int(item["severity_rank"]), item["tool"].casefold(), item["file"].casefold(), item["line"], item["rule_id"]))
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

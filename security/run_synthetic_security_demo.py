#!/usr/bin/env python3
"""Run isolated, synthetic positive controls for the pinned CI security scanners.

Fixtures are created under the CI runner's temporary directory and are never
copied into the repository, deployed, or included in the uploaded artifacts.
Only sanitized Gitleaks metadata and SARIF findings are retained.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any


EXPECTED_SEMGREP = {
    "go-legacy-tls-minimum": 2,
    "go-tls-skip-certificate-verification": 2,
    "go-legacy-hash": 2,
}
EXPECTED_CVE = "CVE-2020-14343"


def docker_run(arguments: list[str], *, expected_codes: set[int]) -> int:
    completed = subprocess.run(
        ["docker", "run", "--rm", *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode not in expected_codes:
        # Do not echo scanner output: it can contain matched secret-like text.
        raise RuntimeError(f"scanner container exited with code {completed.returncode}")
    return completed.returncode


def mount(source: Path, target: str, *, readonly: bool = False) -> str:
    value = f"type=bind,source={source.resolve()},target={target}"
    return value + (",readonly" if readonly else "")


def read_sarif(path: Path) -> list[dict[str, Any]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []
    for run in document.get("runs", []):
        results.extend(result for result in run.get("results", []) if isinstance(result, dict))
    return results


def write_gitleaks_fixture(fixture_dir: Path) -> None:
    fixture_dir.mkdir(parents=True, exist_ok=True)
    parts = ("QSHIELD", "DEMO", "TOKEN", "SHOWCASEONLY")
    synthetic_marker = "_".join(parts)
    (fixture_dir / "app.log").write_text(
        f"timestamp=synthetic event=credential-check marker={synthetic_marker}\n",
        encoding="utf-8",
    )
    (fixture_dir / "gitleaks.toml").write_text(
        """title = "QuantumShield synthetic positive control"

[[rules]]
id = "qshield-synthetic-demo-token"
description = "Synthetic demo marker only; not a credential"
regex = '''QSHIELD_DEMO_TOKEN_[A-Z0-9_]+'''
path = '''app\\.log$'''
keywords = ["QSHIELD_DEMO_TOKEN"]
""",
        encoding="utf-8",
    )


def run_gitleaks(image: str, fixture_dir: Path, raw_dir: Path, reports_dir: Path) -> int:
    raw_report = raw_dir / "gitleaks.json"
    exit_code = docker_run(
        [
            "--network", "none",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
            "--mount", mount(fixture_dir, "/fixture", readonly=True),
            "--mount", mount(raw_dir, "/raw"),
            "--mount", mount(reports_dir, "/reports"),
            image,
            "dir", "--config", "/fixture/gitleaks.toml", "--redact",
            "--report-format", "json", "--report-path", "/raw/gitleaks.json",
            "/fixture/app.log",
        ],
        expected_codes={0, 1},
    )
    if not raw_report.is_file():
        raise RuntimeError("Gitleaks did not write its expected fixture report")
    document = json.loads(raw_report.read_text(encoding="utf-8"))
    findings = document if isinstance(document, list) else document.get("findings", [])
    matches = [
        finding for finding in findings
        if isinstance(finding, dict)
        and (finding.get("RuleID") or finding.get("ruleID")) == "qshield-synthetic-demo-token"
    ]
    if len(matches) != 1:
        raise RuntimeError(f"Gitleaks positive control expected one finding, got {len(matches)}")
    if exit_code != 1:
        raise RuntimeError("Gitleaks detected the marker but did not return its expected nonzero status")
    sanitized = [
        {
            "RuleID": "qshield-synthetic-demo-token",
            "Description": "Synthetic demo marker detected; not a credential",
            "File": str(finding.get("File", "")),
            "StartLine": int(finding.get("StartLine", 0) or 0),
            "EndLine": int(finding.get("EndLine", 0) or 0),
        }
        for finding in matches
    ]
    (reports_dir / "gitleaks.json").write_text(
        json.dumps(sanitized, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    raw_report.unlink(missing_ok=True)
    return len(sanitized)


def run_semgrep(image: str, fixture_dir: Path, reports_dir: Path) -> int:
    report = reports_dir / "demo-semgrep.sarif"
    exit_code = docker_run(
        [
            "--network", "none",
            "--read-only",
            "--env", "HOME=/tmp",
            "--env", "XDG_CACHE_HOME=/tmp/.cache",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
            "--mount", mount(fixture_dir, "/fixture", readonly=True),
            "--mount", mount(reports_dir, "/reports"),
            image,
            "semgrep", "scan", "--metrics=off", "--error", "--strict",
            "--sarif", "--sarif-output=/reports/demo-semgrep.sarif",
            "--config", "/fixture/weak-crypto.yaml", "/fixture/weak-crypto.go",
        ],
        expected_codes={0, 1},
    )
    if not report.is_file():
        raise RuntimeError("Semgrep did not write its expected fixture report")
    results = read_sarif(report)
    counts: dict[str, int] = {}
    for result in results:
        rule_id = str(result.get("ruleId", "")).rsplit(".", maxsplit=1)[-1]
        counts[rule_id] = counts.get(rule_id, 0) + 1
    if counts != EXPECTED_SEMGREP:
        raise RuntimeError(f"Semgrep positive-control counts did not match expected rule counts: {counts}")
    if exit_code == 0:
        raise RuntimeError("Semgrep reported findings but did not return its expected nonzero status")
    return len(results)


def run_trivy_dependency(image: str, fixture_dir: Path, cache_dir: Path, reports_dir: Path) -> int:
    report = reports_dir / "demo-trivy-dependency.sarif"
    docker_run(
        [
            "--mount", mount(fixture_dir, "/fixture", readonly=True),
            "--mount", mount(cache_dir, "/cache"),
            "--mount", mount(reports_dir, "/reports"),
            image,
            "--cache-dir", "/cache", "fs", "--scanners", "vuln",
            "--severity", "HIGH,CRITICAL", "--exit-code", "0",
            "--format", "sarif", "--output", "/reports/demo-trivy-dependency.sarif",
            "/fixture/dependencies",
        ],
        expected_codes={0},
    )
    if not report.is_file():
        raise RuntimeError("Trivy did not write its dependency fixture report")
    results = read_sarif(report)
    payload = report.read_text(encoding="utf-8")
    if EXPECTED_CVE not in payload:
        raise RuntimeError(f"Trivy positive-control report did not include {EXPECTED_CVE}")
    return len(results)


def run_trivy_kubernetes(image: str, fixture_dir: Path, cache_dir: Path, reports_dir: Path) -> int:
    report = reports_dir / "demo-trivy-kubernetes.sarif"
    docker_run(
        [
            "--mount", mount(fixture_dir, "/fixture", readonly=True),
            "--mount", mount(cache_dir, "/cache"),
            "--mount", mount(reports_dir, "/reports"),
            image,
            "--cache-dir", "/cache", "config", "--severity", "HIGH,CRITICAL",
            "--exit-code", "0", "--format", "sarif",
            "--output", "/reports/demo-trivy-kubernetes.sarif", "/fixture/kubernetes",
        ],
        expected_codes={0},
    )
    if not report.is_file():
        raise RuntimeError("Trivy did not write its Kubernetes fixture report")
    results = read_sarif(report)
    if not results:
        raise RuntimeError("Trivy did not detect the intentionally unsafe Kubernetes fixture")
    return len(results)


def prepare_fixtures(root: Path) -> dict[str, Path]:
    semgrep_dir = root / "semgrep"
    semgrep_dir.mkdir(parents=True)
    shutil.copy2("security/semgrep/tests/weak-crypto.go", semgrep_dir / "weak-crypto.go")
    shutil.copy2("security/semgrep/weak-crypto.yaml", semgrep_dir / "weak-crypto.yaml")

    dependency_dir = root / "dependencies"
    dependency_dir.mkdir(parents=True)
    (dependency_dir / "requirements.txt").write_text("PyYAML==5.3.1\n", encoding="utf-8")

    kubernetes_dir = root / "kubernetes"
    kubernetes_dir.mkdir(parents=True)
    (kubernetes_dir / "unsafe-demo-pod.yaml").write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: synthetic-unsafe-demo
  namespace: default
spec:
  hostNetwork: true
  containers:
    - name: demo
      image: nginx:latest
      securityContext:
        privileged: true
        runAsUser: 0
      volumeMounts:
        - name: host-root
          mountPath: /host
  volumes:
    - name: host-root
      hostPath:
        path: /
""",
        encoding="utf-8",
    )
    return {"semgrep": semgrep_dir, "dependency": dependency_dir, "kubernetes": kubernetes_dir}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--reports-dir", type=Path, required=True)
    parser.add_argument("--gitleaks-image", required=True)
    parser.add_argument("--semgrep-image", required=True)
    parser.add_argument("--trivy-image", required=True)
    args = parser.parse_args()

    reports_dir = args.reports_dir.resolve()
    reports_dir.mkdir(parents=True, exist_ok=True)
    args.work_dir.mkdir(parents=True, exist_ok=True)
    args.work_dir = args.work_dir.resolve()
    args.work_dir.chmod(0o700)
    cache_dir = args.work_dir / "trivy-cache"
    cache_dir.mkdir(exist_ok=True)
    cache_dir.chmod(0o700)
    raw_dir = args.work_dir / "gitleaks-raw"
    raw_dir.mkdir(exist_ok=True)
    raw_dir.chmod(0o700)

    controls: list[dict[str, Any]] = []
    failed = False
    with tempfile.TemporaryDirectory(prefix="qshield-synthetic-", dir=args.work_dir) as temporary:
        fixture_root = Path(temporary)
        try:
            paths = prepare_fixtures(fixture_root)
            gitleaks_dir = fixture_root / "gitleaks"
            write_gitleaks_fixture(gitleaks_dir)
            checks = [
                ("gitleaks", "expected synthetic secret-marker detection", lambda: run_gitleaks(args.gitleaks_image, gitleaks_dir, raw_dir, reports_dir)),
                ("semgrep", "expected three weak-cryptography rule families", lambda: run_semgrep(args.semgrep_image, paths["semgrep"], reports_dir)),
                ("trivy-dependency", f"expected {EXPECTED_CVE} in the disposable dependency fixture", lambda: run_trivy_dependency(args.trivy_image, fixture_root, cache_dir, reports_dir)),
                ("trivy-kubernetes", "expected unsafe workload configuration detection", lambda: run_trivy_kubernetes(args.trivy_image, fixture_root, cache_dir, reports_dir)),
            ]
            for control_id, expectation, action in checks:
                try:
                    count = action()
                    controls.append({"id": control_id, "status": "passed", "expected": expectation, "finding_count": count})
                    print(f"PASS synthetic positive control: {control_id} ({count} finding(s))")
                except Exception as error:  # noqa: BLE001 - record all scanner failures in the CI artifact.
                    failed = True
                    controls.append({"id": control_id, "status": "failed", "expected": expectation, "finding_count": 0, "error": str(error)})
                    print(f"FAIL synthetic positive control: {control_id}: {error}", file=sys.stderr)
        finally:
            summary = {
                "schema": "quantumshield.synthetic-security-controls.v1",
                "classification": "DEMO / SYNTHETIC POSITIVE CONTROLS — NOT PRODUCT FINDINGS",
                "fixtures_deployed": False,
                "fixtures_committed": False,
                "controls": controls,
            }
            (reports_dir / "demo-control-summary.json").write_text(
                json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

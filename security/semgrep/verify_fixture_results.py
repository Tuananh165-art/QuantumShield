#!/usr/bin/env python3
"""Verify the expected findings from the weak-crypto Semgrep fixture scan."""

from collections import Counter
import json
from pathlib import Path
import sys


EXPECTED = {
    "go-legacy-tls-minimum": 2,
    "go-tls-skip-certificate-verification": 2,
    "go-legacy-hash": 2,
}


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_fixture_results.py <semgrep-json-report>", file=sys.stderr)
        return 2

    report_path = Path(sys.argv[1])
    try:
        report = json.loads(report_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"Could not read Semgrep fixture report: {error}", file=sys.stderr)
        return 2

    errors = report.get("errors", [])
    if errors:
        print(f"Semgrep reported scan errors: {errors}", file=sys.stderr)
        return 1

    actual = Counter(
        result.get("check_id", "").rsplit(".", maxsplit=1)[-1]
        for result in report.get("results", [])
    )
    if actual != Counter(EXPECTED):
        print(f"Expected Semgrep fixture findings {EXPECTED}, received {dict(actual)}", file=sys.stderr)
        return 1

    print("Semgrep weak-crypto rule fixtures passed (two expected findings per rule).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Build an unsigned inventory with an operator-supplied image digest."""

import argparse
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from security.image_evidence import build_local_system_cbom  # noqa: E402

MAX_SBOM_BYTES = 5 * 1024 * 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-sha256", required=True, help="OCI image manifest digest, without sha256:")
    parser.add_argument("--sbom", required=True, type=Path, help="CycloneDX JSON file")
    parser.add_argument("--output", required=True, type=Path, help="New output path (must not exist)")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.image_sha256):
        parser.error("--image-sha256 must be 64 lowercase hexadecimal characters")
    try:
        if args.sbom.is_symlink() or not args.sbom.is_file():
            raise ValueError("SBOM must be a regular, non-symlink file")
        if args.sbom.stat().st_size > MAX_SBOM_BYTES:
            raise ValueError("SBOM exceeds the 5 MiB input limit")
        sbom = args.sbom.read_bytes()
        if len(sbom) > MAX_SBOM_BYTES:
            raise ValueError("SBOM exceeds the 5 MiB input limit")
        payload = build_local_system_cbom(args.image_sha256, sbom, ROOT)
        output = args.output.absolute()
        output.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"Wrote unsigned informational inventory: {output}")
    print("The digest-to-SBOM association is not verified by this command.")
    print("Readiness score: 0; runtime coverage: 0. This is not release provenance.")


if __name__ == "__main__":
    main()

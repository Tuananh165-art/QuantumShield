#!/usr/bin/env python3
"""Write an ML-DSA evidence public-key ring without exposing the signing seed."""

import argparse
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "ai-agent-orchestrator"))

from qshield.evidence import EvidenceSigner, merge_evidence_public_keyring  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path, help="path to the 32-byte active evidence seed")
    parser.add_argument("output", type=Path, help="path for the public-only JSON keyring")
    parser.add_argument("--previous", type=Path, help="prior public-only keyring to retain during rotation")
    args = parser.parse_args()
    if args.seed.resolve() == args.output.resolve():
        parser.error("output must not overwrite the private seed")

    signer = EvidenceSigner.from_seed(args.seed.read_bytes())
    previous = args.previous.read_bytes() if args.previous else b""
    keys = merge_evidence_public_keyring(previous, signer.public_key_bytes)
    document = {
        "algorithm": "ML-DSA-65",
        "keys": {kid: base64.b64encode(key).decode("ascii") for kid, key in sorted(keys.items())},
    }
    args.output.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

import argparse
import subprocess
import uuid
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Export an exact image from a local kind node containerd store.")
    parser.add_argument("--node", required=True, help="Docker container name of the kind node")
    parser.add_argument("--image", required=True, help="image reference in the node containerd store")
    parser.add_argument("--output", required=True, type=Path, help="local OCI archive output path")
    args = parser.parse_args()
    if not args.node or args.node.startswith("-") or not args.image or args.image.startswith("-"):
        parser.error("node and image must be non-empty names")
    remote = f"/tmp/qshield-image-{uuid.uuid4().hex}.tar"
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        export = subprocess.run(
            ["docker", "exec", args.node, "ctr", "-n", "k8s.io", "images", "export",
             "--platform", "linux/amd64", remote, args.image],
            capture_output=True, timeout=180, check=False,
        )
        if export.returncode:
            raise RuntimeError("containerd image export failed")
        archive = subprocess.run(
            ["docker", "exec", args.node, "cat", remote],
            capture_output=True, timeout=180, check=False,
        )
        if archive.returncode or not archive.stdout:
            raise RuntimeError("containerd image archive could not be read")
        output.write_bytes(archive.stdout)
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        parser.exit(2, f"error: {exc}\n")
    finally:
        subprocess.run(["docker", "exec", args.node, "rm", "-f", remote],
                       capture_output=True, timeout=15, check=False)
    print(f"Exported {args.image} from {args.node} to {output} ({output.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

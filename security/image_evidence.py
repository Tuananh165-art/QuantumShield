"""Build the scoped PR inventory and in-toto statement for one OCI manifest."""

import ast
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import tomllib


def _loads_unique_json(raw):
    def reject_constant(value):
        raise ValueError(f"non-standard JSON constant: {value}")

    def reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON object key")
            result[key] = value
        return result

    def parse_finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("JSON number is outside the finite range")
        return number

    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant, parse_float=parse_finite_float,
    )


def _build_signer_cbom(image_hash, sbom_bytes, service):
    if not re.fullmatch(r"[0-9a-f]{64}", image_hash):
        raise ValueError("Expected a SHA-256 OCI manifest digest")
    sbom = _loads_unique_json(sbom_bytes)
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("Invalid image SBOM")
    components = sbom.get("components", [])
    if not isinstance(components, list) or any(
        not isinstance(component, dict) for component in components
    ):
        raise ValueError("Invalid image SBOM components")
    project = tomllib.loads((service / "pyproject.toml").read_text())["project"]
    signer = Path("qshield/evidence.py")
    calls = {
        ast.unparse(node.func)
        for node in ast.walk(ast.parse((service / signer).read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
    }
    crypto_versions = [
        component.get("version")
        for component in components
        if component.get("name") == "cryptography"
    ]
    crypto_version = None
    if crypto_versions and all(
        isinstance(version, str) and version == crypto_versions[0]
        for version in crypto_versions
    ):
        crypto_version = crypto_versions[0]
    entries = []
    for primitive, call, component, version in (
        ("ML-DSA-65", "mldsa.MLDSA65PrivateKey.generate", "cryptography", crypto_version),
        ("SHA-256", "hashlib.sha256", project["name"], project["version"]),
    ):
        present = call in calls and isinstance(version, str) and bool(version)
        entries.append({
            "component": component, "version": version, "primitive": primitive,
            "hop": "forensic manifest", "source": signer.as_posix(),
            "status": "source_reference" if present else "unknown",
            "confidence": "static" if present else "unknown", "weight": 0.5, "verified": 0,
        })
    total_weight = sum(entry["weight"] for entry in entries)
    if not total_weight or any(
        not math.isfinite(entry["weight"]) or entry["weight"] < 0
        or not isinstance(entry["verified"], (int, float))
        or isinstance(entry["verified"], bool) or not math.isfinite(entry["verified"])
        or not 0 <= entry["verified"] <= 1
        for entry in entries
    ):
        raise ValueError("Invalid CBOM score inputs")
    verified_score = round(100 * sum(entry["weight"] * entry["verified"] for entry in entries) / total_weight, 2)
    coverage = round(100 * sum(entry["weight"] for entry in entries if entry["status"] != "unknown") / total_weight, 2)
    runtime_coverage = round(100 * sum(
        entry["weight"] for entry in entries if entry["status"] == "runtime_verified"
    ) / total_weight, 2)
    cbom = {"image_sha256": image_hash, "scope": "orchestrator forensic signer",
            "entries": entries, "verified_score": verified_score, "coverage": coverage,
            "runtime_coverage": runtime_coverage}
    return project, json.dumps(cbom, indent=2).encode()


def build_evidence(image_hash, sbom_bytes, service, repository, revision,
                   go_inventory_bytes=None, go_sboms=None):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Expected a GitHub owner/repository")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Expected a full Git commit SHA")
    project, cbom_bytes = _build_signer_cbom(image_hash, sbom_bytes, service)
    system_cbom_bytes = build_system_cbom(
        image_hash, service.parents[1], cbom_bytes, go_inventory_bytes, go_sboms,
        repository, revision,
    )
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": project["name"], "digest": {"sha256": image_hash}}],
        "predicateType": "urn:quantumshield:pr-inventory:v2",
        "predicate": {
            "signer_scope": "disposable PR key; untrusted for releases",
            "source": {"repository": repository, "revision": revision},
            "sha256": {"sbom.cdx.json": hashlib.sha256(sbom_bytes).hexdigest(),
                       "cbom.json": hashlib.sha256(cbom_bytes).hexdigest(),
                       "system-cbom.json": hashlib.sha256(system_cbom_bytes).hexdigest(),
                       **({"go-images.json": hashlib.sha256(go_inventory_bytes).hexdigest()}
                          if go_inventory_bytes is not None else {})},
        },
    }
    return cbom_bytes, json.dumps(statement, indent=2).encode()


def build_local_system_cbom(image_hash, sbom_bytes, repository_root):
    """Build an unsigned inventory; the caller-supplied digest/SBOM relation is unverified."""
    service = Path(repository_root) / "src/ai-agent-orchestrator"
    _, signer_cbom_bytes = _build_signer_cbom(image_hash, sbom_bytes, service)
    return build_system_cbom(image_hash, repository_root, signer_cbom_bytes)


def _verified_go_image_inventory(inventory_bytes, sboms, repository, revision):
    if inventory_bytes is None:
        return {}
    if not isinstance(sboms, dict) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository or "") \
            or not re.fullmatch(r"[0-9a-f]{40}", revision or ""):
        raise ValueError("Go image inventory requires SBOMs and the expected source revision")
    inventory = _loads_unique_json(inventory_bytes)
    services = ("checkoutservice", "frontend", "productcatalogservice", "shippingservice")
    if not isinstance(inventory, dict) or set(inventory) != {"schema", "source", "images"} \
            or inventory.get("schema") != "quantumshield.go-image-inventory.v2" \
            or inventory.get("source") != {"repository": repository, "revision": revision} \
            or not isinstance(inventory.get("images"), list) or len(inventory["images"]) != len(services) \
            or set(sboms) != set(services):
        raise ValueError("Go image inventory source or service set does not match this build")
    verified = {}
    for item in inventory["images"]:
        if not isinstance(item, dict) or set(item) != {"service", "digest", "sbom"}:
            raise ValueError("Invalid Go image inventory record")
        name = item["service"]
        if not isinstance(name, str) or name not in services or name in verified:
            raise ValueError("Go image inventory has an unknown or duplicate service")
        digest, sbom_digest = item["digest"], item["sbom"]
        if not isinstance(digest, dict) or set(digest) != {"sha256"} \
                or not isinstance(digest["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", digest["sha256"]) \
                or not isinstance(sbom_digest, dict) or set(sbom_digest) != {"sha256"} \
                or not isinstance(sbom_digest["sha256"], str) \
                or not re.fullmatch(r"[0-9a-f]{64}", sbom_digest["sha256"]):
            raise ValueError("Invalid Go image or SBOM digest")
        sbom_bytes = sboms[name]
        if not isinstance(sbom_bytes, bytes) or hashlib.sha256(sbom_bytes).hexdigest() != sbom_digest["sha256"]:
            raise ValueError("Go service SBOM does not match its inventory digest")
        sbom = _loads_unique_json(sbom_bytes)
        if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX" \
                or not isinstance(sbom.get("components", []), list):
            raise ValueError("Invalid Go service CycloneDX SBOM")
        verified[name] = {"image_sha256": digest["sha256"], "sbom_sha256": sbom_digest["sha256"]}
    return verified


def build_system_cbom(image_hash, repository_root, signer_cbom_bytes, go_inventory_bytes=None,
                      go_sboms=None, repository=None, revision=None):
    """Build a weighted system inventory without upgrading static config to runtime proof."""
    if not re.fullmatch(r"[0-9a-f]{64}", image_hash):
        raise ValueError("Expected a SHA-256 OCI manifest digest")
    signer_cbom = _loads_unique_json(signer_cbom_bytes)
    if not isinstance(signer_cbom, dict) or signer_cbom.get("image_sha256") != image_hash:
        raise ValueError("Signer CBOM must be bound to the same image digest")
    signer_entries = signer_cbom.get("entries")
    if not isinstance(signer_entries, list):
        raise ValueError("Invalid signer CBOM entries")
    signer_entry = next((entry for entry in signer_entries
                         if isinstance(entry, dict) and entry.get("primitive") == "ML-DSA-65"), None)
    if signer_entry is None:
        raise ValueError("Signer CBOM does not inventory ML-DSA-65")

    root = Path(repository_root)
    go_images = _verified_go_image_inventory(
        go_inventory_bytes, go_sboms, repository, revision,
    )
    entries = []

    def configured_entry(component, primitive, hop, source, weight, markers):
        source_path = root / source
        configured = source_path.is_file()
        content = source_path.read_text(encoding="utf-8") if configured else ""
        configured = configured and all(marker in content for marker in markers)
        return {
            "component": component, "version": None, "primitive": primitive, "hop": hop,
            "source": source.replace("\\", "/"),
            "status": "source_reference" if configured else "unknown",
            "confidence": "static" if configured else "unknown", "weight": weight, "verified": 0,
        }

    # The infrastructure class owns exactly 80% of the fixed readiness denominator.
    ambient_entry = configured_entry("istio-ambient", "PQC HBONE policy", "Istio Ambient HBONE",
                                     "kustomize/components/istio-ambient-pqc/ztunnel-values.yaml", 0.40,
                                     ("COMPLIANCE_POLICY: pqc",))
    istiod_values = root / "kustomize/components/istio-ambient-pqc/istiod-values.yaml"
    if not istiod_values.is_file() or "COMPLIANCE_POLICY: pqc" not in istiod_values.read_text(encoding="utf-8"):
        ambient_entry.update(status="unknown", confidence="unknown")

    entries.extend((
        configured_entry("cloudflare/cloudflared", "QUIC post-quantum tunnel", "Cloudflare tunnel",
                         "kustomize/overlays/onprem-cloudflare/cloudflared.yaml", 0.20,
                         ("--protocol, quic", "--post-quantum")),
        configured_entry("nginx-pqc-gateway", "X25519MLKEM768", "NGINX origin TLS",
                         "kustomize/components/pqc-nginx/nginx.conf", 0.20,
                         ("ssl_protocols TLSv1.3;", "ssl_ecdh_curve X25519MLKEM768;")),
        ambient_entry,
    ))

    # A signed CI inventory establishes build/source references, never runtime PQ readiness.
    for service_name in ("checkoutservice", "frontend", "productcatalogservice", "shippingservice"):
        image = go_images.get(service_name)
        entry = {
            "component": service_name, "version": None, "primitive": "application crypto inventory",
            "hop": f"Go service: {service_name}", "source": f"src/{service_name}/go.mod",
            "status": "source_reference" if image else "unknown",
            "confidence": "static" if image else "unknown", "weight": 0.025, "verified": 0,
        }
        if image:
            entry.update(image)
        entries.append(entry)

    # The application/DFIR class owns 20%; the signer gets half of that allocation.
    entries.append({
        **signer_entry, "hop": "forensic manifest", "weight": 0.10, "verified": 0,
    })
    total_weight = sum(entry["weight"] for entry in entries)
    if len(entries) > 64 or not math.isclose(total_weight, 1.0, abs_tol=0.000001):
        raise ValueError("Invalid system CBOM weight inventory")
    score = round(100 * sum(entry["weight"] * entry["verified"] for entry in entries) / total_weight, 2)
    coverage = round(100 * sum(entry["weight"] for entry in entries if entry["status"] != "unknown") / total_weight, 2)
    runtime_coverage = round(100 * sum(
        entry["weight"] for entry in entries if entry["status"] == "runtime_verified"
    ) / total_weight, 2)
    cbom = {"image_sha256": image_hash, "scope": "quantumshield-system", "entries": entries,
            "verified_score": score, "coverage": coverage, "runtime_coverage": runtime_coverage}
    if go_inventory_bytes is not None:
        cbom["go_image_inventory_sha256"] = hashlib.sha256(go_inventory_bytes).hexdigest()
    return json.dumps(cbom, indent=2).encode()


if __name__ == "__main__":
    directory = Path(sys.argv[2])
    go_inventory = (directory / "go-images.json").read_bytes()
    go_sboms = {name: (directory / f"sbom-{name}.cdx.json").read_bytes() for name in
                ("checkoutservice", "frontend", "productcatalogservice", "shippingservice")}
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    revision = os.environ.get("GITHUB_SHA", "")
    cbom, statement = build_evidence(sys.argv[1], (directory / "sbom.cdx.json").read_bytes(),
                                     Path("src/ai-agent-orchestrator"),
                                     repository, revision, go_inventory, go_sboms)
    (directory / "cbom.json").write_bytes(cbom)
    (directory / "system-cbom.json").write_bytes(
        build_system_cbom(sys.argv[1], Path.cwd(), cbom, go_inventory, go_sboms,
                          repository, revision)
    )
    (directory / "statement.json").write_bytes(statement)

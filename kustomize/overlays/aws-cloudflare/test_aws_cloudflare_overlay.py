from pathlib import Path
import re
import subprocess

import yaml


def test_aws_cloudflare_overlay_is_mirrored_and_gated_by_exact_egress():
    root = Path(__file__).parents[3]
    overlay_dir = root / "kustomize/overlays/aws-cloudflare"
    overlay = yaml.safe_load((overlay_dir / "kustomization.yaml").read_text(encoding="utf-8"))
    assert "../aws" in overlay["resources"]
    assert overlay["components"] == ["../../components/cloudflared"]
    subprocess.check_output(["kubectl", "kustomize", str(overlay_dir)])
    image, = overlay["images"]
    assert re.fullmatch(
        r"(?:replace-with-ecr-registry\.invalid|[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)/quantumshield/cloudflared",
        image["newName"],
    )
    assert re.fullmatch(r"sha256:[a-f0-9]{64}", image["digest"])

    source_manifest = list(yaml.safe_load_all(
        (root / "kustomize/components/cloudflared/cloudflared.yaml").read_text(encoding="utf-8")
    ))
    deployment = next(doc for doc in source_manifest if doc and doc.get("kind") == "Deployment")
    source_digest = deployment["spec"]["template"]["spec"]["containers"][0]["image"].split("@", 1)[1]
    assert source_digest == "sha256:9279d09c5f587cdbab2ae8caceb5ea6a9b887e003973d8af2056177e51ff5640"

    terraform = (root / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
    variables = (root / "terraform/aws/02-ephemeral-eks/variables.tf").read_text(encoding="utf-8")
    assert 'variable "cloudflare_tunnel_egress_enabled"' in variables
    assert "default     = false" in variables
    assert 'resource "aws_vpc_security_group_egress_rule" "cloudflare_tunnel"' in terraform
    assert "var.cloudflare_tunnel_egress_enabled ? local.cloudflare_tunnel_cidrs : toset([])" in terraform
    assert 'ip_protocol       = "udp"' in terraform
    assert 'from_port         = 7844' in terraform
    assert 'to_port           = 7844' in terraform
    terraform_cidrs = set(re.findall(r'"(198\.41\.(?:192|200)\.[0-9]{1,3}/32)"', terraform))
    policy = next(doc for doc in source_manifest if doc and doc.get("metadata", {}).get("name") == "cloudflared-egress")
    manifest_v4 = {peer["ipBlock"]["cidr"] for peer in policy["spec"]["egress"][1]["to"]
                    if ":" not in peer["ipBlock"]["cidr"]}
    assert len(terraform_cidrs) == len(manifest_v4) == 20
    assert terraform_cidrs == manifest_v4
    assert 'output "tunnel_repository_urls"' in (root / "terraform/aws/01-persistent/outputs.tf").read_text()


if __name__ == "__main__":
    test_aws_cloudflare_overlay_is_mirrored_and_gated_by_exact_egress()

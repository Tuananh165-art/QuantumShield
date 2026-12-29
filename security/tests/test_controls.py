import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock

import yaml

from security.image_evidence import build_evidence, build_system_cbom
from security.pqc_evidence import build_pqc_handshake_evidence, write_report


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
SECURITY = ROOT / "kustomize/security"


def read_yaml(path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def read_yaml_documents(path):
    return list(yaml.safe_load_all(path.read_text(encoding="utf-8")))


def workflow_files(directory):
    return sorted((*directory.glob("*.yaml"), *directory.glob("*.yml")))


class Controls(unittest.TestCase):
    def require_temporary_file_access(self):
        try:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporary:
                Path(temporary, "write-check").write_bytes(b"")
        except PermissionError as error:
            self.skipTest(f"sandbox blocks temporary file writes: {error}")

    def test_all_boutique_health_probes_tolerate_transient_local_latency(self):
        kustomize_probe_count = 0
        for path in sorted((ROOT / "kustomize/base").glob("*.yaml")):
            for document in read_yaml_documents(path):
                if not document or document.get("kind") != "Deployment":
                    continue
                containers = document["spec"]["template"]["spec"]["containers"]
                for container in containers:
                    for probe_name in ("readinessProbe", "livenessProbe"):
                        probe = container.get(probe_name)
                        if probe is None:
                            continue
                        kustomize_probe_count += 1
                        self.assertEqual(
                            probe.get("timeoutSeconds"), 3,
                            f"{path.name}:{container['name']} {probe_name} timeout",
                        )
                        if probe_name == "livenessProbe":
                            self.assertEqual(
                                probe.get("failureThreshold"), 5,
                                f"{path.name}:{container['name']} liveness failure threshold",
                            )
        self.assertGreater(kustomize_probe_count, 0)

        helm_probe_count = 0
        helm_liveness_count = 0
        for path in sorted((ROOT / "helm-chart/templates").glob("*.yaml")):
            source = path.read_text(encoding="utf-8")
            probe_count = source.count("readinessProbe:") + source.count("livenessProbe:")
            liveness_count = source.count("livenessProbe:")
            if not probe_count:
                continue
            helm_probe_count += probe_count
            helm_liveness_count += liveness_count
            self.assertEqual(source.count("timeoutSeconds: 3"), probe_count, path.name)
            self.assertEqual(source.count("failureThreshold: 5"), liveness_count, path.name)
        self.assertGreater(helm_probe_count, 0)
        self.assertGreater(helm_liveness_count, 0)

    def test_guarded_health_probe_rollout_contract_is_in_offline_validation(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        self.assertIn("test-apply-onprem-health-probes.ps1", validator)
        rollout_test = (ROOT / "scripts/test-apply-onprem-health-probes.ps1").read_text(encoding="utf-8")
        self.assertIn("apply-onprem-health-probes.ps1", rollout_test)

    def test_onprem_pqc_gateway_guide_covers_tls_secret_image_and_handshake(self):
        guide = (ROOT / "docs/guides/02-onprem-setup-guide.md").read_text(encoding="utf-8")
        build = guide.index("docker build -t $gatewayImage")
        secret = guide.index("create secret tls qshield-pqc-tls")
        deploy = guide.index("kubectl --context=$context apply -k kustomize/overlays/pqc-nginx")
        probe = guide.index("probe-pqc-deployment.ps1 -Context $context")

        self.assertLess(build, secret)
        self.assertLess(secret, deploy)
        self.assertLess(deploy, probe)
        self.assertIn("-CaFile $gatewayCert", guide)
        self.assertIn("-ReportPath $runtimePqcEvidence", guide)
        self.assertIn('$runtimePqcEvidence = Join-Path $env:TEMP', guide)
        self.assertIn("-days 30 -subj '/CN=localhost'", guide)
        self.assertIn("subjectAltName=DNS:localhost,IP:127.0.0.1", guide)
        self.assertIn("self-signed RSA certificate", guide)

    def test_pqc_handshake_probe_requires_trusted_certificate_and_hostname(self):
        probe_source = (ROOT / "scripts/probe-pqc-handshake.ps1").read_text(encoding="utf-8")
        guide = (ROOT / "docs/guides/02-onprem-setup-guide.md").read_text(encoding="utf-8")
        ambient_guide = (ROOT / "kustomize/components/istio-ambient-pqc/README.md").read_text(encoding="utf-8")
        verification_spec = (ROOT / "docs/specs/06-testing-verification-and-demo-spec.md").read_text(encoding="utf-8")
        for required in ("'-verify', '3'", "'-verify_return_error'", "'-verify_hostname', 'localhost'", "'-CAfile', $CaFile"):
            self.assertIn(required, probe_source)
        self.assertIn("Verification: OK", probe_source)
        self.assertIn("A local CA certificate file is required", probe_source)
        self.assertIn("-CaFile $gatewayCert", guide)
        self.assertIn("-CaFile $gatewayCert", ambient_guide)
        self.assertIn("port-forward --address 127.0.0.1", ambient_guide)
        self.assertIn("verify the certificate chain against the local CA file", verification_spec)
        self.assertIn("verify hostname `localhost`", verification_spec)
        self.assertIn("không xác lập danh tính public", guide)

    def test_deployed_pqc_probe_binds_a_stable_pod_image_and_service_endpoint(self):
        probe = (ROOT / "scripts/probe-pqc-deployment.ps1").read_text(encoding="utf-8")
        for required in (
            "check-local-context.ps1", "Get-QsGatewaySnapshot", "endpointslices",
            "imageID", "-ReturnEvidence", "Assert-QsStableGatewaySnapshot",
            "runtime_deployment_verified = $true", "port-forward", "127.0.0.1",
            "Write-QsReportAtomically", "probe_script_sha256", "image_digest",
            "quantumshield.pqc-deployment-evidence.v2", "replicaset",
            "endpoint_slice_uid", "deployment_template_sha256", "service_uid",
            "updatedReplicas -ne 1", "availableReplicas -ne 1",
            "pod-template-hash", "replica_set_uid",
            "replicaSetContainers[0].image -cne $desiredContainers[0].image",
            "addresses).Count -ne 1",
            "operator_attestation = $true",
            "Refusing to overwrite PQC runtime evidence",
        ):
            self.assertIn(required, probe)
        before = probe.index("$initial = Get-QsGatewaySnapshot")
        handshake = probe.index("-ReturnEvidence")
        after = probe.index("$final = Get-QsGatewaySnapshot")
        report = probe.index("Write-QsReportAtomically $ReportPath")
        self.assertLess(before, handshake)
        self.assertLess(handshake, after)
        self.assertLess(after, report)

    def test_onprem_dns_egress_covers_active_workloads_and_excludes_quarantine(self):
        policies = list(yaml.safe_load_all(
            (ROOT / "kustomize/overlays/onprem/network-policies.yaml").read_text(encoding="utf-8")
        ))
        dns_policy, = [policy for policy in policies if policy["metadata"]["name"] == "allow-service-dns"]
        spec = dns_policy["spec"]

        self.assertEqual(spec["podSelector"], {
            "matchLabels": {"quantumshield.io/network-state": "active"},
        })
        self.assertEqual(spec["policyTypes"], ["Egress"])
        peer, = spec["egress"][0]["to"]
        self.assertEqual(peer["namespaceSelector"]["matchLabels"], {
            "kubernetes.io/metadata.name": "kube-system",
        })
        self.assertEqual(peer["podSelector"]["matchLabels"], {"k8s-app": "kube-dns"})
        self.assertEqual(
            {(port["protocol"], port["port"]) for port in spec["egress"][0]["ports"]},
            {("UDP", 53), ("TCP", 53)},
        )

    def test_local_demo_labels_kyverno_fixture_as_offline_not_live_admission(self):
        demo = (ROOT / "docs/guides/05-hackathon-demo-and-qa-script.md").read_text(encoding="utf-8")
        spec = (ROOT / "docs/specs/06-testing-verification-and-demo-spec.md").read_text(encoding="utf-8")
        local_overlay = (ROOT / "kustomize/overlays/onprem/kustomization.yaml").read_text(encoding="utf-8")
        kyverno_test = read_yaml(ROOT / "kustomize/security/kyverno/tests/kyverno-test.yaml")
        results = [
            result for result in kyverno_test["results"]
            if result.get("resources") == ["tag-only-pod"]
        ]

        self.assertIn("kyverno test kustomize/security/kyverno/tests", demo)
        self.assertIn("không phải admission trực tiếp trên cluster local", demo)
        self.assertIn("probe-kyverno-admission.ps1 -Context $eksContext", demo)
        self.assertIn("Không mô tả đây là admission trực tiếp trên kind/on-prem", spec)
        self.assertNotIn("kyverno", local_overlay.lower())
        self.assertEqual(
            {(result["policy"], result["result"]) for result in results},
            {
                ("require-nonroot", "pass"),
                ("require-image-digest", "fail"),
                ("require-networkpolicy", "pass"),
                ("protect-network-state", "pass"),
            },
        )

    def test_boutique_workloads_keep_restricted_container_security_contexts(self):
        base = ROOT / "kustomize/base"
        resources = yaml.safe_load((base / "kustomization.yaml").read_text(encoding="utf-8"))["resources"]
        deployments = [
            resource
            for name in resources
            for resource in yaml.safe_load_all((base / name).read_text(encoding="utf-8"))
            if resource and resource.get("kind") == "Deployment"
        ]
        self.assertTrue(deployments)
        for deployment in deployments:
            pod_spec = deployment["spec"]["template"]["spec"]
            pod_security = pod_spec["securityContext"]
            self.assertIs(pod_security["runAsNonRoot"], True, deployment["metadata"]["name"])
            self.assertGreater(pod_security["runAsUser"], 0, deployment["metadata"]["name"])
            for container in pod_spec.get("initContainers", []) + pod_spec["containers"]:
                with self.subTest(deployment=deployment["metadata"]["name"], container=container["name"]):
                    security = container["securityContext"]
                    self.assertIs(security.get("runAsNonRoot", pod_security["runAsNonRoot"]), True)
                    self.assertGreater(security.get("runAsUser", pod_security["runAsUser"]), 0)
                    self.assertIs(security["allowPrivilegeEscalation"], False)
                    self.assertIs(security["privileged"], False)
                    self.assertIs(security["readOnlyRootFilesystem"], True)
                    self.assertIn("ALL", security["capabilities"]["drop"])

    def test_local_go_images_are_distroless_nonroot_and_built_from_module_toolchains(self):
        services = ("frontend", "checkoutservice", "productcatalogservice", "shippingservice")
        for service in services:
            with self.subTest(service=service):
                module = ROOT / "src" / service
                version = re.search(
                    r"^toolchain go([0-9]+\.[0-9]+\.[0-9]+)$",
                    (module / "go.mod").read_text(encoding="utf-8"),
                    re.MULTILINE,
                ).group(1)
                dockerfile = (module / "Dockerfile").read_text(encoding="utf-8")
                self.assertRegex(dockerfile, rf"(?m)^FROM --platform=\$BUILDPLATFORM golang:{re.escape(version)}-alpine@sha256:[0-9a-f]{{64}} AS builder$")
                self.assertRegex(dockerfile, r"(?m)^FROM gcr\.io/distroless/static-debian13:nonroot@sha256:[0-9a-f]{64}$")
                self.assertIn("CGO_ENABLED=0 go build", dockerfile)
                self.assertIn("USER nonroot:nonroot", dockerfile)

        overlay = yaml.load(
            (ROOT / "kustomize/overlays/onprem/kustomization.yaml").read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        images = {image["name"]: image for image in overlay["images"]}
        for service in services:
            source = f"us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo/{service}"
            self.assertEqual(images[source]["newName"], f"quantumshield/{service}")
            self.assertEqual(images[source]["newTag"], "local-v1")

    def test_cni_enforcement_gate_uses_real_packets_and_is_documented(self):
        workflow = read_yaml(WORKFLOWS / "quantumshield-cni-ci.yaml")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertIn("pull_request", workflow["on"])
        steps = workflow["jobs"]["cni-packet-smoke"]["steps"]
        kubectl_install = next(
            step for step in steps
            if step.get("name") == "Install kubectl compatible with the pinned Kubernetes 1.35 cluster"
        )
        kind_install = next(
            step for step in steps
            if step.get("name") == "Install pinned kind binary with upstream checksum"
        )
        kubectl_verify = next(step for step in steps if step.get("name") == "Verify isolated runner tools")
        bootstrap = next(step for step in steps if step.get("name") == "Create disposable local kind cluster with Cilium")
        probe = next(step for step in steps if step.get("name") == "Probe real ingress, egress and Service selection")
        cleanup = next(step for step in steps if step.get("name") == "Delete the ephemeral runner cluster")
        self.assertIn("setup-local-cluster.ps1", bootstrap["run"])
        self.assertLess(steps.index(kubectl_install), steps.index(kubectl_verify))
        self.assertLess(steps.index(kind_install), steps.index(kubectl_verify))
        self.assertLess(steps.index(kubectl_verify), steps.index(bootstrap))
        self.assertIn("version=v0.33.0", kind_install["run"])
        self.assertIn("kind-linux-amd64.sha256sum", kind_install["run"])
        self.assertIn('[[ \"$actual\" == \"$expected\" ]]', kind_install["run"])
        self.assertIn("kind version | grep -Eq '^kind v0[.]33[.]0", kubectl_verify["run"])
        self.assertIn("version=v1.35.11", kubectl_install["run"])
        self.assertIn("sha256sum --check --status", kubectl_install["run"])
        self.assertIn('"v1[.]35[.]11"', kubectl_verify["run"])
        self.assertIn("test-local-cni-enforcement.ps1", probe["run"])
        self.assertEqual(cleanup["if"], "always()")
        self.assertIn("quantumshield-kind-owned", cleanup["run"])
        guide = (ROOT / "docs/guides/02-onprem-setup-guide.md").read_text(encoding="utf-8")
        self.assertLess(
            guide.index("test-local-cni-enforcement.ps1 -Context $context"),
            guide.index("kubectl kustomize kustomize"),
        )
        verification = (ROOT / "security/verification.md").read_text(encoding="utf-8")
        self.assertIn("packet result remains an operator attestation", verification)
        self.assertIn("ISOLATED_VERIFIED", verification)

    def test_github_actions_are_pinned_to_full_commit_shas(self):
        for workflow_path in workflow_files(WORKFLOWS):
            workflow = read_yaml(workflow_path)
            for job in workflow.get("jobs", {}).values():
                references = [job.get("uses")]
                references.extend(step.get("uses") for step in job.get("steps", []))
                for action in references:
                    if action and not action.startswith("./"):
                        with self.subTest(workflow=workflow_path.name, action=action):
                            self.assertRegex(action, r"^[^@\s]+@[0-9a-f]{40}$")

    def test_workflow_discovery_includes_both_yaml_extensions(self):
        with mock.patch.object(
            Path, "glob", side_effect=lambda pattern: {
                "*.yaml": [Path("pr.yaml")],
                "*.yml": [Path("pr.yml")],
            }[pattern],
        ):
            self.assertEqual([path.name for path in workflow_files(Path("fixture"))], ["pr.yaml", "pr.yml"])

    def test_pre_commit_security_and_terraform_hooks_are_pinned(self):
        config = read_yaml(ROOT / ".pre-commit-config.yaml")
        hooks = {
            (repository["repo"], hook["id"]): hook
            for repository in config["repos"]
            for hook in repository["hooks"]
        }
        self.assertEqual(
            set(hooks),
            {
                ("https://github.com/gitleaks/gitleaks", "gitleaks"),
                ("https://github.com/hadolint/hadolint", "hadolint"),
                ("https://github.com/antonbabenko/pre-commit-terraform", "terraform_fmt"),
            },
        )
        self.assertEqual(
            [repository["rev"] for repository in config["repos"]],
            ["v8.30.1", "v2.15.1", "v1.109.6"],
        )
        spec = (ROOT / "docs/specs/04-devsecops-8-stage-pipeline-and-policy-spec.md").read_text(encoding="utf-8")
        self.assertIn("pre-commit install", spec)
        self.assertIn("Hadolint v2.15.1", spec)

    def test_gcp_release_workflow_is_removed_and_local_release_inputs_stay_bounded(self):
        self.assertFalse((WORKFLOWS / "make-release.yaml").exists())
        workflow_docs = (WORKFLOWS / "README.md").read_text(encoding="utf-8")
        self.assertIn("GCP `make-release.yaml` GitHub Actions entrypoint was removed", workflow_docs)
        self.assertIn("scripts/publish-aws-ecr-images.ps1", workflow_docs)
        release_script = (ROOT / "docs/releasing/make-release.sh").read_text(encoding="utf-8")
        self.assertLess(
            release_script.index('git pull'),
            release_script.index('git show-ref --verify --quiet "refs/tags/${TAG}"'),
        )
        self.assertLess(
            release_script.index('git show-ref --verify --quiet "refs/tags/${TAG}"'),
            release_script.index('"${SCRIPT_DIR}"/make-docker-images.sh'),
        )
        validator = ROOT / "scripts/validate-release-inputs.sh"
        bash = "bash"
        if os.name == "nt":
            git_executable = shutil.which("git")
            if git_executable:
                git_bash = Path(git_executable).resolve().parents[1] / "bin" / "bash.exe"
                if git_bash.is_file():
                    bash = str(git_bash)
        accepted = {
            "VERSION": "v1.2.3",
            "REPO_PREFIX": "us-central1-docker.pkg.dev/online-boutique-ci/microservices-demo",
            "PROJECT_ID": "online-boutique-ci",
        }
        for overrides, should_pass in (
            ({}, True),
            ({"REPO_PREFIX": "attacker.example/online-boutique-ci/repo"}, False),
            ({"REPO_PREFIX": "us-central1-docker.pkg.dev/attacker-project/repo"}, False),
            ({"REPO_PREFIX": "us-central1-docker.pkg.dev/online-boutique-ci/attacker"}, False),
            ({"PROJECT_ID": "other-project"}, False),
            ({"VERSION": "v1.2.3;touch /tmp/qshield-release-input"}, False),
        ):
            result = subprocess.run(
                [bash, validator.relative_to(ROOT).as_posix()],
                env={**os.environ, **accepted, **overrides},
                capture_output=True,
                text=True,
                check=False,
                cwd=ROOT,
            )
            launch_output = (result.stdout + result.stderr).replace("\x00", "")
            if (
                "Bash/Service/CreateInstance/E_ACCESSDENIED" in launch_output
                or "couldn't create signal pipe" in launch_output.lower()
                or "win32 error 5" in launch_output.lower()
            ):
                self.skipTest("sandbox blocks launching Bash subprocesses")
            self.assertEqual(result.returncode == 0, should_pass, result.stderr)

    def test_archived_gke_jobs(self):
        self.assertFalse((WORKFLOWS / "cleanup.yaml").exists())
        self.assertFalse((WORKFLOWS / "deploy-pr.yaml").exists())
        self.assertFalse((WORKFLOWS / "make-release.yaml").exists())
        main = read_yaml(WORKFLOWS / "ci-main.yaml")
        self.assertEqual(set(main["jobs"]), {"code-tests"})

    def test_active_workflows_do_not_authenticate_to_gcp_or_publish_to_gar(self):
        for path in workflow_files(WORKFLOWS):
            content = path.read_text(encoding="utf-8").lower()
            for forbidden in (
                "google-github-actions/auth",
                "workload_identity_provider",
                "gcloud ",
                "gsutil ",
                "docker.pkg.dev",
            ):
                self.assertNotIn(forbidden, content, path.name)

    def test_argocd_installs_kyverno_and_policies_before_aws_workloads(self):
        apps = {
            document["metadata"]["name"]: document
            for path in (ROOT / "argocd/apps").glob("*.yaml")
            for document in read_yaml_documents(path)
            if document and document.get("kind") == "Application"
        }
        root_app = read_yaml(ROOT / "argocd/app-of-apps.yaml")
        kyverno = apps["kyverno"]
        policies = apps["quantumshield-policies"]
        workloads = apps["quantumshield-aws"]
        self.assertTrue(root_app["spec"]["source"]["directory"]["recurse"])
        self.assertEqual(root_app["spec"]["source"]["path"], "argocd/apps")
        self.assertEqual(kyverno["spec"]["source"]["chart"], "kyverno")
        self.assertEqual(kyverno["spec"]["source"]["targetRevision"], "3.10.0")
        self.assertEqual(kyverno["spec"]["destination"]["namespace"], "kyverno")
        self.assertEqual(policies["spec"]["source"]["path"], "kustomize/security/kyverno")
        self.assertTrue((ROOT / policies["spec"]["source"]["path"] / "kustomization.yaml").is_file())
        self.assertTrue((ROOT / workloads["spec"]["source"]["path"] / "kustomization.yaml").is_file())
        argocd_policy = read_yaml_documents(ROOT / "argocd/apps/01-argocd-egress.yaml")[0]["spec"]
        self.assertEqual(argocd_policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(argocd_policy["ingress"], [{
            "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "argocd"}}}]
        }])
        self.assertEqual(argocd_policy["egress"], [
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "argocd"}}}]},
            {
                "to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                    "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                }],
                "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
            },
            {
                "to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
                "ports": [{"protocol": "TCP", "port": 443}],
            },
            {
                "to": [{"ipBlock": {"cidr": "10.42.0.254/32"}}],
                "ports": [{"protocol": "TCP", "port": 3128}],
            },
        ])
        kyverno_policy = read_yaml_documents(ROOT / "argocd/apps/02-kyverno-egress.yaml")[0]["spec"]
        self.assertEqual(kyverno_policy["policyTypes"], ["Egress"])
        self.assertEqual(kyverno_policy["egress"], [
            {
                "to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                    "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                }],
                "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
            },
            {"to": [{"ipBlock": {"cidr": "10.96.0.1/32"}}], "ports": [{"protocol": "TCP", "port": 443}]},
        ])
        coredns_policy = read_yaml_documents(ROOT / "kustomize/overlays/aws/coredns-upstream-egress.yaml")[0]["spec"]
        self.assertEqual(coredns_policy["policyTypes"], ["Egress"])
        self.assertEqual(coredns_policy["podSelector"], {"matchLabels": {"k8s-app": "kube-dns"}})
        self.assertEqual(coredns_policy["egress"], [
            {
                "to": [{"ipBlock": {"cidr": "10.42.0.2/32"}}, {"ipBlock": {"cidr": "169.254.169.253/32"}}],
                "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
            },
            {"to": [{"ipBlock": {"cidr": "10.96.0.1/32"}}], "ports": [{"protocol": "TCP", "port": 443}]},
        ])
        ebs_policy = read_yaml_documents(ROOT / "kustomize/overlays/aws/ebs-csi-egress.yaml")[0]["spec"]
        self.assertEqual(ebs_policy["policyTypes"], ["Egress"])
        self.assertEqual(ebs_policy["podSelector"], {
            "matchLabels": {"app": "ebs-csi-controller", "app.kubernetes.io/name": "aws-ebs-csi-driver"}
        })
        self.assertEqual(ebs_policy["egress"], [
            {
                "to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                    "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                }],
                "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
            },
            {"to": [{"ipBlock": {"cidr": "10.96.0.1/32"}}], "ports": [{"protocol": "TCP", "port": 443}]},
            {
                "to": [
                    {"ipBlock": {"cidr": "10.42.0.118/32"}},
                    {"ipBlock": {"cidr": "10.42.0.96/32"}},
                    {"ipBlock": {"cidr": "10.42.1.243/32"}},
                    {"ipBlock": {"cidr": "10.42.1.4/32"}},
                ],
                "ports": [{"protocol": "TCP", "port": 443}],
            },
        ])
        argocd_values = read_yaml(ROOT / "argocd/bootstrap/helm-values.yaml")
        self.assertEqual(argocd_values["global"]["networkPolicy"]["create"], "false")
        aws_guide = (ROOT / "docs/guides/03-aws-terraform-deploy-guide.md").read_text(encoding="utf-8")
        self.assertIn("security group", aws_guide)
        self.assertIn("general_https_egress_cidrs", aws_guide)
        self.assertIn("quantumshield-policies", aws_guide)
        self.assertIn("e4bff97cb24481fdc6a55b5b9a9ce23df4e77b02e4d8319c3bd9c17d78038707", aws_guide)
        self.assertIn("helm pull argo/argo-cd --version 10.20.4 --destination $argoChartDirectory", aws_guide)
        self.assertIn("helm upgrade --install argocd $argoChartPath", aws_guide)
        self.assertNotIn("helm upgrade --install argocd argo/argo-cd", aws_guide)
        self.assertLess(aws_guide.index("Argo CD chart package SHA-256 mismatch"),
                        aws_guide.index("helm upgrade --install argocd $argoChartPath"))
        publisher = (ROOT / "scripts/publish-aws-ecr-images.ps1").read_text(encoding="utf-8")
        self.assertIn("[string]$OutputPath", publisher)
        self.assertIn("Publisher report path must be outside the repository.", publisher)
        self.assertIn("Refusing to overwrite publisher report:", publisher)
        self.assertIn("[IO.File]::Move($temporaryReport, $reportPath)", publisher)
        self.assertIn("$resultJson = $result | ConvertTo-Json -Depth 5", publisher)
        self.assertIn("-OutputPath $publishReportPath", aws_guide)
        self.assertIn("$release = Get-Content -LiteralPath $publishReportPath -Raw | ConvertFrom-Json", aws_guide)
        self.assertNotIn("Read-Host 'Enter the immutable qs-* tag printed by the image publisher'", aws_guide)
        self.assertIn(
            "FROM redis@sha256:2bde1a2433be5f310d1be735ac9024348caee9e03de84e20f17bc324d8c04177",
            (ROOT / "src/redis/Dockerfile").read_text(encoding="utf-8"),
        )
        self.assertIn("$argocdVersion = 'v3.6.7'", publisher)
        self.assertIn("'verify', $argocdSourceImage", publisher)
        self.assertIn("$argocdSourceDigests[0] -ne $argocdExpectedSignedDigest", publisher)
        self.assertIn("docker buildx imagetools inspect --raw $argocdSourceDigestImage", publisher)
        self.assertIn("'build', '--pull', '--no-cache', '--platform', 'linux/amd64', '--tag', $argocdReleaseImage", publisher)
        self.assertIn("$argocdExpectedCopyDigest", publisher)
        self.assertIn("Could not resolve the derived Argo CD ECR manifest digest.", publisher)
        self.assertIn("same immutable `$releaseTag`", aws_guide)
        self.assertIn("--set-string redis.image.tag=$releaseTag", aws_guide)
        self.assertIn("--set-string global.image.tag=$releaseTag", aws_guide)
        self.assertNotIn("docker pull ecr-public.aws.com/docker/library/redis", aws_guide)
        self.assertNotIn("docker pull quay.io/argoproj/argocd", aws_guide)
        self.assertLess(kyverno["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"],
                        policies["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"])
        self.assertLess(policies["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"],
                        workloads["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"])
        self.assertNotIn("automated", json.dumps(apps))

    def test_kyverno_admission_probe_is_eks_scoped_server_side_dry_run(self):
        script = (ROOT / "scripts/probe-kyverno-admission.ps1").read_text(encoding="utf-8")
        self.assertIn("[Parameter(Mandatory)][string] $Context", script)
        self.assertIn(r"$server.Host -notmatch '\.eks\.amazonaws\.com$'", script)
        self.assertIn("create --dry-run=server -f -", script)
        self.assertIn("require-image-digest|Pin each regular", script)
        self.assertIn("system:serviceaccount:security-ops:containment-mcp", script)
        self.assertIn("--dry-run=server", script)
        self.assertIn("/spec/containers/0/image", script)
        self.assertIn("protect-network-state", script)
        self.assertIn("auth can-i impersonate serviceaccounts", script)
        self.assertIn("app=paymentservice,quantumshield.io/network-state=active", script)
        self.assertIn("app=frontend,quantumshield.io/network-state=active", script)
        self.assertIn("--type=json --patch $patchJson --dry-run=server", script)
        self.assertNotIn("kubectl apply", script)
        self.assertNotIn("kubectl create -f", script)
        self.assertIn("probe-kyverno-admission.ps1", (ROOT / "docs/guides/03-aws-terraform-deploy-guide.md").read_text(encoding="utf-8"))
        self.assertIn("probe-kyverno-admission.ps1", (ROOT / "docs/guides/06-manual-handover-and-deploy-checklist.md").read_text(encoding="utf-8"))
        fixtures = ROOT / "kustomize/security/kyverno/acceptance"
        tag_only = yaml.safe_load((fixtures / "tag-only-pod.yaml").read_text(encoding="utf-8"))
        digest = yaml.safe_load((fixtures / "digest-pinned-pod.yaml").read_text(encoding="utf-8"))
        self.assertNotIn("@sha256:", tag_only["spec"]["containers"][0]["image"])
        self.assertRegex(digest["spec"]["containers"][0]["image"], r"@sha256:[0-9a-f]{64}$")

    def test_probe_cleanup_is_scoped_to_created_pod_uid(self):
        probe = (ROOT / "scripts/probe-quarantine.ps1").read_text(encoding="utf-8")
        delete_helper = (ROOT / "scripts/local-kube-delete.ps1").read_text(encoding="utf-8")
        local_api_guard = probe.split("function Get-QsLocalApiUri", 1)[1].split("function New-QsEphemeralPatch", 1)[0]
        submit_request = probe.split("$response = Invoke-RestMethod", 1)[1].split("if ($response.status", 1)[0]
        self.assertIn("[System.Net.IPAddress]::IsLoopback($address)", local_api_guard)
        self.assertIn("-MaximumRedirection 0", submit_request)
        self.assertIn("create -f - -o json", probe)
        self.assertIn("while true; do nc -l -p 15005 || sleep 1; done", probe)
        self.assertIn(r"if ($Name -notmatch '\Aqss-[a-f0-9]{32}\z' -or", probe)
        self.assertIn("Invoke-QsLocalUidDelete", probe)
        self.assertNotIn("--preconditions=uid=", probe)
        self.assertIn("resourceVersion = $ResourceVersion", delete_helper)
        self.assertIn("preconditions = @{ uid = $Uid; resourceVersion = $ResourceVersion }", delete_helper)
        self.assertIn("$Name -match '\\Aqss-[a-f0-9]{32}\\z'", delete_helper)
        self.assertIn("if ($sourcePod)", probe)
        self.assertLess(
            probe.index("$sourcePodUid = $sourcePod.metadata.uid"),
            probe.index("$sourcePod = Wait-QsSourcePod $sourceProbe $sourcePodUid"),
        )
        self.assertIn("$sourcePodCurrent = Get-QsJson @('get', 'pod', '-n', 'security-ops', $sourceProbe, '-o', 'json')", probe)
        self.assertIn("Assert-PodUid $sourcePodCurrent $sourcePodUid", probe)
        self.assertIn("Get-QsSourcePodDeleteRequest $sourceProbe $sourcePodUid $sourcePodCurrent.metadata.resourceVersion", probe)
        self.assertIn("function Test-QsContainerStatusesUnchanged", probe)
        self.assertIn("Test-QsContainerStatusesUnchanged $targetAfter $target", probe)
        self.assertIn("Test-QsContainerStatusesUnchanged $siblingAfter $siblingPod", probe)
        self.assertIn("Test-QsContainerStatusesUnchanged $sourceAfter $sourcePod", probe)
        self.assertIn("$currentStatus.containerID -cne $expectedStatus.containerID", probe)
        self.assertIn("$currentStatus.restartCount -ne $expectedStatus.restartCount", probe)
        self.assertIn("$currentStatus.state.running.startedAt -cne $expectedStatus.state.running.startedAt", probe)
        self.assertLess(probe.index("Test-QsContainerStatusesUnchanged $targetAfter $target"), probe.index("$probeReport = @{"))
        self.assertLess(probe.index("Test-QsContainerStatusesUnchanged $siblingAfter $siblingPod"), probe.index("$probeReport = @{"))
        self.assertLess(probe.index("Test-QsContainerStatusesUnchanged $sourceAfter $sourcePod"), probe.index("$probeReport = @{"))
        self.assertIn("$target.status.podIP 50051) 'target Pod-IP payment listener before ingress probe'", probe)
        self.assertIn("$target.status.podIP 50051) 'target Pod-IP payment listener after ingress probe'", probe)
        self.assertNotIn("127.0.0.1' 50051) 'target", probe)
        self.assertIn("Assert-QsProbeAddress 'target Pod' $target.status.podIP", probe)
        self.assertIn("Assert-QsProbeAddress 'source Pod' $sourcePod.status.podIP", probe)
        self.assertIn("Assert-QsProbeAddress 'sibling Pod' $siblingPod.status.podIP", probe)
        self.assertIn("if ($Context -cne 'kind-quantumshield')", probe)
        self.assertIn("$octets[0] -ne 10 -or $octets[1] -ne 244", probe)
        self.assertIn("'10.244.0.1'", probe)
        self.assertIn("'10.0.0.1'", probe)
        self.assertIn("targetAfter.status.podIP -cne $target.status.podIP", probe)
        self.assertIn("siblingAfter.status.podIP -cne $siblingPod.status.podIP", probe)
        self.assertIn("sourceAfter.status.podIP -cne $sourcePod.status.podIP", probe)
        self.assertIn("paymentservice EndpointSlice contains an unattributed endpoint.", probe)
        self.assertIn("addresses -contains $ExpectedSiblingIp", probe)
        self.assertIn("Assert-SiblingEndpoint $endpointsAfter.items $TargetUid $sibling.targetRef.uid $siblingAfter.status.podIP", probe)
        self.assertIn("Self-test failed: a stale positive-control sibling IP was accepted.", probe)
        self.assertIn("Self-test failed: an endpoint without Pod identity was accepted.", probe)
        self.assertLess(
            probe.index("target Pod-IP payment listener before ingress probe"),
            probe.index("'ingress'"),
        )
        self.assertGreater(
            probe.index("target Pod-IP payment listener after ingress probe"),
            probe.index("'ingress'"),
        )
        self.assertIn("New-QsLocalDeleteOptions $Uid $ResourceVersion", delete_helper)
        self.assertIn("Convert-QsCreatedSourcePod $output $Name", probe)
        self.assertIn("get', 'pod', '-n', 'security-ops', $Name, '-o', 'json", probe)
        self.assertIn("-o json 2>$null", probe)
        create_pod = probe.split("function New-QsSourcePod([string] $Name)", 1)[1].split("function Assert-QsSourcePodIdentity", 1)[0]
        self.assertIn("$createExitCode = $LASTEXITCODE", create_pod)
        self.assertLess(create_pod.index("$createExitCode = $LASTEXITCODE"), create_pod.index("Get-QsJson"))
        self.assertLess(create_pod.index("Get-QsJson"), create_pod.index("return $created"))
        self.assertIn("Assert-QsSourcePodOwnership $created", create_pod)
        self.assertGreater(
            probe.index('Write-Output "PASS: direct packet probes'),
            probe.index("} finally {", probe.index("$sourcePod = New-QsSourcePod")),
        )

    def test_demo_reset_uses_uid_and_resource_version_preconditions(self):
        reset = (ROOT / "scripts/reset-demo.ps1").read_text(encoding="utf-8")
        delete_helper = (ROOT / "scripts/local-kube-delete.ps1").read_text(encoding="utf-8")
        self.assertIn("Invoke-QsLocalUidDelete", reset)
        self.assertIn("metadata.resourceVersion", reset)
        self.assertNotIn("kubectl \"--context=$Context\" delete", reset)
        self.assertIn("preconditions = @{ uid = $Uid; resourceVersion = $ResourceVersion }", delete_helper)
        self.assertIn("127.0.0.1", delete_helper)
        self.assertIn("New-QsLocalDeleteOptions", delete_helper)
        self.assertIn("$null = Invoke-RestMethod -Method Delete", delete_helper)
        self.assertNotIn("$result.status -ne 'Success'", delete_helper)
        self.assertIn("$Name -eq 'quantumshield-canary'", delete_helper)
        self.assertIn("$Name -eq 'quantumshield-canary-marker'", delete_helper)

    def test_pull_request_permissions_and_stages(self):
        for path in workflow_files(WORKFLOWS):
            workflow = read_yaml(path)
            events = workflow["on"]
            self.assertNotIn("pull_request_target", events)
            self.assertNotIn("workflow_run", events)
            for job in workflow.get("jobs", {}).values():
                for step in job.get("steps", []):
                    if step.get("uses", "").startswith("actions/checkout@"):
                        self.assertEqual(step.get("with", {}).get("persist-credentials"), "false", path.name)
                    uses = step.get("uses")
                    if uses and not uses.startswith("./"):
                        self.assertRegex(uses, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", path.name)
            if "pull_request" in events:
                for job in workflow["jobs"].values():
                    permissions = job.get("permissions", workflow.get("permissions"))
                    self.assertEqual(permissions, {"contents": "read"}, path.name)
                pull_request_workflow = json.dumps(workflow)
                for forbidden in ("id-token: write", "google-github-actions/auth", "aws-actions/configure-aws-credentials",
                                  "aws sts ", "aws s3 ", "aws eks ", "aws iam ", "gcloud ", "gsutil ", "az ", "kubectl apply", "kubectl delete",
                                  "helm install", "helm upgrade", "terraform apply", "terraform destroy", "${{ secrets."):
                    self.assertNotIn(forbidden, pull_request_workflow, path.name)
        upstream_pr = read_yaml(WORKFLOWS / "ci-pr.yaml")
        expected_go_toolchains = {
            re.search(r"^toolchain go([0-9]+\.[0-9]+\.[0-9]+)$", (ROOT / "src" / module / "go.mod").read_text(), re.MULTILINE).group(1)
            for module in ("checkoutservice", "shippingservice", "productcatalogservice", "frontend")
        }
        self.assertEqual(len(expected_go_toolchains), 1)
        expected_go_toolchain, = expected_go_toolchains
        upstream_actions = {
            step["uses"]
            for job in upstream_pr["jobs"].values()
            for step in job.get("steps", [])
            if step.get("uses", "").startswith("actions/")
        }
        self.assertEqual(
            upstream_actions,
            {
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "actions/setup-dotnet@0f4a354dd5547a28c70b7853dbd95d5b67886e73",
                "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
            },
        )
        main_workflow = read_yaml(WORKFLOWS / "ci-main.yaml")
        for source in (upstream_pr, main_workflow):
            go_setup_steps = [
                step for job in source["jobs"].values() for step in job.get("steps", [])
                if step.get("uses", "").startswith("actions/setup-go@")
            ]
            self.assertEqual(len(go_setup_steps), 1)
            self.assertEqual(go_setup_steps[0]["with"]["go-version"], expected_go_toolchain)
            go_steps = [
                step
                for job in source["jobs"].values()
                for step in job.get("steps", [])
                if step.get("name") == "Go Module Tests and Vet"
            ]
            self.assertEqual(len(go_steps), 1)
            self.assertEqual(go_steps[0]["timeout-minutes"], "20")
            go_run = go_steps[0]["run"]
            for module in ("checkoutservice", "shippingservice", "productcatalogservice", "frontend"):
                self.assertIn(f'"{module}"', go_run)
            self.assertIn('cd "src/$GO_MODULE"', go_run)
            self.assertIn("go test -mod=readonly ./...", go_run)
            self.assertIn("go vet -mod=readonly ./...", go_run)
        pipeline = read_yaml(WORKFLOWS / "quantumshield-ci.yaml")
        steps = pipeline["jobs"]["verify"]["steps"]
        self.assertEqual(
            pipeline["jobs"]["verify"]["env"]["TRIVY"],
            "ghcr.io/aquasecurity/trivy:0.61.1@sha256:91bcccab7cb503127b0d792db7c652c4e556c9ff30eeb0908b6ae1980d7727ad",
        )
        self.assertEqual(
            pipeline["jobs"]["verify"]["env"]["SEMGREP"],
            "semgrep/semgrep:1.188.0@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8",
        )
        self.assertIn("--sarif --sarif-output=/reports/semgrep.sarif", next(step for step in steps if step.get("id") == "sast")["run"])
        self.assertIn("--format sarif --output /reports/trivy-source.sarif", next(step for step in steps if step.get("id") == "sca")["run"])
        lint_run = next(step for step in steps if step.get("id") == "lint")["run"]
        self.assertIn(
            "uv run --project src/ai-agent-orchestrator --locked --extra dev python -m unittest discover -s security/tests",
            lint_run,
        )
        self.assertNotIn("pip install PyYAML", lint_run)
        iac_run = next(step for step in steps if step.get("id") == "iac")["run"]
        self.assertIn("trivy-kustomize.sarif", iac_run)
        self.assertIn("trivy-terraform.sarif", iac_run)
        self.assertIn('"$PWD/terraform/aws:/src:ro"', iac_run)
        for overlay in (
            "kustomize/overlays/onprem",
            "kustomize/overlays/pqc-nginx",
            "kustomize/overlays/ambient-pqc-nginx",
            "kustomize/overlays/onprem-minio",
            "kustomize/overlays/aws",
            "kustomize/overlays/aws-cloudflare",
        ):
            self.assertIn(f"kubectl kustomize {overlay}", iac_run)
        self.assertIn("kustomize_scan_status=$?", iac_run)
        self.assertIn("terraform_scan_status=$?", iac_run)
        self.assertIn("semgrep_test_status=$?", next(step for step in steps if step.get("id") == "sast")["run"])
        image_step = next(step for step in steps if step.get("id") == "image")
        image_run = image_step["run"]
        self.assertIn("trivy-image.sarif", image_run)
        for service in ("frontend", "checkoutservice", "productcatalogservice", "shippingservice"):
            self.assertIn(service, image_run)
        self.assertIn("trivy-go-$service.sarif", image_run)
        self.assertIn("sbom-$service.cdx.json", image_run)
        self.assertIn('tar -xf "$go_archive" -C "$go_layout"', image_run)
        self.assertIn('tar -xf "$image_archive" -C "$image_layout"', image_run)
        self.assertIn('image --input /image', image_run)
        self.assertNotIn('--input /image.tar', image_run)
        self.assertIn("go-images.json", image_run)
        reports = next(step for step in steps if "quantumshield-security-reports-" in json.dumps(step))
        self.assertEqual(reports["if"], "always()")
        self.assertEqual(reports["with"]["retention-days"], "7")
        self.assertEqual(reports["with"]["if-no-files-found"], "ignore")
        self.assertNotIn("security-events: write", json.dumps(pipeline))
        secret_step = next(step for step in steps if step.get("id") == "secret")
        self.assertIn('"$GITLEAKS"', secret_step["run"])
        self.assertEqual(
            pipeline["jobs"]["verify"]["env"]["GITLEAKS"],
            "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
        )
        self.assertEqual([step["id"] for step in steps if "id" in step],
                         ["secret", "lint", "unit", "sast", "sca", "iac", "image", "demo", "attest"])
        attest_step = next(step for step in steps if step.get("id") == "attest")["run"]
        cosign_installer = next(step for step in steps if step.get("uses", "").startswith("sigstore/cosign-installer@"))
        self.assertEqual(
            cosign_installer["uses"],
            "sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab",
        )
        self.assertEqual(cosign_installer["with"]["cosign-release"], "v3.1.6")
        upload_steps = [step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]
        artifact_step = upload_steps[0]
        evidence_artifact = next(step for step in upload_steps if "pr-evidence-orchestrator-sha256-" in step["with"]["name"])
        self.assertIn("trap 'rm -f \"$RUNNER_TEMP/pr-key.key\"; unset COSIGN_PASSWORD' EXIT", attest_step)
        self.assertIn('cosign generate-key-pair --output-key-prefix "$RUNNER_TEMP/pr-key"', attest_step)
        self.assertIn("--bundle evidence/statement.sigstore.json", attest_step)
        self.assertIn("--bundle evidence/go-images.sigstore.json", attest_step)
        self.assertNotIn("--output-signature", attest_step)
        self.assertNotIn("--tlog-upload=false", attest_step)
        self.assertNotIn("pr-key.key", artifact_step["with"]["path"])
        self.assertEqual(evidence_artifact["with"]["path"], "evidence/")
        self.assertEqual(evidence_artifact["with"]["if-no-files-found"], "error")
        self.assertIn("${{ steps.image.outputs.hash }}", evidence_artifact["with"]["name"])
        self.assertGreater(steps.index(evidence_artifact), next(i for i, step in enumerate(steps) if step.get("id") == "attest"))
        iac_step = next(step for step in steps if step.get("id") == "iac")["run"]
        self.assertIn("kyverno-cli_v1.20.0_linux_x86_64.tar.gz", iac_step)
        self.assertIn("sha256sum --check kyverno.sha256", iac_step)
        self.assertIn("b33755669f3337ff7d172f45382b55f0a96f39c87cf66c7f18274ef5cc414292", iac_step)
        self.assertNotIn("ghcr.io/kyverno/kyverno-cli", iac_step)
        lint_step = next(step for step in steps if step.get("id") == "lint")["run"]
        pipeline_spec = (ROOT / "docs/specs/04-devsecops-8-stage-pipeline-and-policy-spec.md").read_text(encoding="utf-8")
        workflow_paths = workflow_files(WORKFLOWS)
        self.assertTrue(workflow_paths)
        for workflow_path in workflow_paths:
            with self.subTest(workflow=workflow_path.name):
                self.assertIn(f".github/workflows/{workflow_path.name}", lint_step)
                self.assertIn(f"`{workflow_path.name}`", pipeline_spec)
        self.assertIn(
            "pwsh -NoLogo -NoProfile -File scripts/check-aws-cni-strict.ps1 -SelfTest",
            lint_step,
        )
        self.assertIn(
            "pwsh -NoLogo -NoProfile -File scripts/test-aws-cni-strict.ps1",
            lint_step,
        )
        for fixture in (
            "test-local-context.ps1",
            "test-local-cluster-bootstrap.ps1",
            "test-local-cni-enforcement.ps1 -SelfTest",
            "test-probe-quarantine.ps1",
            "test-demo-replay.ps1",
            "test-probe-pqc-handshake.ps1",
            "test-render-aws-forensics-egress.ps1",
            "check-aws-cni-strict.ps1",
            "test-aws-cni-strict.ps1",
            "test-publish-aws-ecr-images.ps1",
            "new-qshield-local-secrets.ps1 -SelfTest",
            "test-validate-all-local.ps1",
        ):
            self.assertIn(f"pwsh -NoLogo -NoProfile -File scripts/{fixture}", lint_step)
        publisher = (ROOT / "scripts/publish-aws-ecr-images.ps1").read_text(encoding="utf-8")
        self.assertIn("describe-image-scan-findings", publisher)
        self.assertIn("sts get-caller-identity --region $Region", publisher)
        self.assertIn("-ExistingTag", publisher)
        self.assertIn("monitoring_repository_urls", publisher)
        self.assertIn("$expectedMonitoringRepositories", publisher)
        self.assertIn("tunnel_repository_urls", publisher)
        self.assertIn("$expectedTunnelRepositories", publisher)
        self.assertIn("kyverno_repository_urls", publisher)
        self.assertIn("$expectedKyvernoRepositories", publisher)
        self.assertIn("argocd_repository_url", publisher)
        self.assertIn("must contain exactly one linux/amd64 image manifest", publisher)
        self.assertIn("docker buildx version", publisher)
        buildx_preflight = publisher.index("$buildxVersion = (& docker buildx version")
        terraform_state_read = publisher.index("$microservicesJson = & terraform")
        aws_caller_check = publisher.index("aws sts get-caller-identity")
        self.assertLess(buildx_preflight, terraform_state_read)
        self.assertLess(terraform_state_read, aws_caller_check)
        self.assertIn("'verify', $argocdSourceImage", publisher)
        self.assertIn("certificate-identity-regexp", publisher)
        self.assertIn("COSIGN_REPOSITORY = 'ghcr.io/kyverno/signatures'", publisher)
        self.assertIn("$kyvernoVerifiedSources[$name] = $sourceDigestImage", publisher)
        self.assertIn("$existingMetadata.imageDetails[0].imageDigest -ne $releaseMetadata.imageDetails[0].imageDigest", publisher)
        self.assertIn("all 23 exact digests", publisher)
        for step in steps:
            if "uses" in step:
                self.assertRegex(step["uses"], r"^[^@\s]+@[0-9a-f]{40}$", step["uses"])
        text = json.dumps(steps)
        self.assertIn(
            "rhysd/actionlint:1.7.7@sha256:887a259a5a534f3c4f36cb02dca341673c6089431057242cdc931e9f133147e9",
            text,
        )
        for forbidden in ("${{ secrets.", "google-github-actions", "aws-actions", "kubectl apply", "docker push"):
            self.assertNotIn(forbidden, text)
        image_step = next(step for step in steps if step.get("id") == "image")["run"]
        self.assertIn('type=oci,dest=$image_archive,tar=true', image_step)
        self.assertIn("tar -xOf \"$image_archive\" index.json", image_step)
        self.assertIn('tar -xf "$image_archive" -C "$image_layout"', image_step)
        self.assertIn("--input /image", image_step)
        self.assertNotIn("--input /image.tar", image_step)
        self.assertNotIn("--input /oci", image_step)

    def test_cni_packet_workflow_uses_only_a_disposable_local_cluster(self):
        workflow = read_yaml(WORKFLOWS / "quantumshield-cni-ci.yaml")
        self.assertEqual(workflow["on"]["push"]["branches"], ["main"])
        self.assertIn("workflow_dispatch", workflow["on"])
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        job = workflow["jobs"]["cni-packet-smoke"]
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        self.assertEqual(job["timeout-minutes"], "45")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        steps = job["steps"]
        helm_installer = next(step for step in steps if step.get("uses", "").startswith("azure/setup-helm@"))
        self.assertEqual(helm_installer["uses"], "azure/setup-helm@9bc31f4ebc9c6b171d7bfbaa5d006ae7abdb4310")
        self.assertEqual(helm_installer["with"]["version"], "4.3.3")
        cosign_installer = next(step for step in steps if step.get("uses", "").startswith("sigstore/cosign-installer@"))
        self.assertEqual(
            cosign_installer["uses"],
            "sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab",
        )
        self.assertEqual(cosign_installer["with"]["cosign-release"], "v3.1.6")
        tools_step = next(step for step in steps if step.get("name") == "Verify isolated runner tools")
        kind_install_step = next(step for step in steps if step.get("name") == "Install pinned kind binary with upstream checksum")
        bootstrap_step = next(step for step in steps if step.get("name") == "Create disposable local kind cluster with Cilium")
        probe_step = next(step for step in steps if step.get("name") == "Probe real ingress, egress and Service selection")
        self.assertIn("kind-linux-amd64.sha256sum", kind_install_step["run"])
        self.assertIn("version=v0.33.0", kind_install_step["run"])
        self.assertLess(steps.index(kind_install_step), steps.index(tools_step))
        self.assertIn("kind version | grep -Eq '^kind v0[.]33[.]0", tools_step["run"])
        self.assertIn("kind get clusters", tools_step["run"])
        self.assertIn("Refusing to reuse an existing kind cluster", tools_step["run"])
        self.assertIn('test ! -e "$RUNNER_TEMP/quantumshield-kind-owned"', tools_step["run"])
        self.assertIn('test "$(helm version --short | cut -d+ -f1)" = v4.3.3', tools_step["run"])
        self.assertRegex(steps[0]["uses"], r"^[^@\s]+@[0-9a-f]{40}$")
        self.assertEqual(steps[0]["with"]["persist-credentials"], "false")
        self.assertIn("setup-local-cluster.ps1", bootstrap_step["run"])
        self.assertIn('-OwnershipMarkerPath "$RUNNER_TEMP/quantumshield-kind-owned"', bootstrap_step["run"])
        self.assertIn('-OwnershipToken "$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"', bootstrap_step["run"])
        self.assertIn("test-local-cni-enforcement.ps1", probe_step["run"])
        cleanup = steps[-1]["run"]
        self.assertIn('[ "$(cat "$ownership")" = "kind-quantumshield|$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" ]', cleanup)
        self.assertIn('clusters="$(kind get clusters)" || { echo "Unable to inspect kind clusters; preserving ownership marker."; exit 1; }', cleanup)
        self.assertIn('kind delete cluster --name quantumshield || { echo "Failed to delete owned quantumshield kind cluster; preserving ownership marker."; exit 1; }', cleanup)
        self.assertIn('clusters="$(kind get clusters)" || { echo "Unable to verify kind cluster deletion; preserving ownership marker."; exit 1; }', cleanup)
        self.assertIn('if printf \'%s\\n\' "$clusters" | grep -Fxq quantumshield; then', cleanup)
        self.assertIn('echo "Owned quantumshield kind cluster still exists; preserving ownership marker."', cleanup)
        self.assertLess(cleanup.index("kind delete cluster"), cleanup.index('rm -f "$ownership"'))

    def test_cni_packet_probe_rejects_missing_or_invalid_addresses(self):
        probe = (ROOT / "scripts/test-local-cni-enforcement.ps1").read_text(encoding="utf-8")
        self.assertIn("$proxyOutput = Get-Content -LiteralPath $stdoutPath -Raw", probe)
        self.assertIn("if ($null -eq $proxyOutput) { $proxyOutput = '' }", probe)
        self.assertIn("function Assert-QsIpAddress", probe)
        self.assertIn("[System.Net.IPAddress]::TryParse", probe)
        self.assertIn("function Assert-QsDistinctPods", probe)
        self.assertIn("Assert-QsDistinctPods @($target, $sibling, $source)", probe)
        self.assertLess(
            probe.index("Assert-QsDistinctPods @($target, $sibling, $source)"),
            probe.index("Assert-QsConnected 'source' 'probe' $target.status.podIP"),
        )
        self.assertIn("CNI smoke Pods must have distinct, valid Kubernetes UIDs.", probe)
        self.assertIn("CNI smoke Pods must have distinct canonical IPv4 Pod addresses.", probe)
        self.assertIn("CNI probe accepted duplicate Pod UIDs.", probe)
        self.assertIn("CNI probe accepted duplicate Pod IPs.", probe)
        self.assertIn("printf QS_PROBE_EXIT=%s \"$result\"", probe)
        self.assertIn("listenerPodName = $ListenerPodName", probe)
        self.assertIn("listenerPodUid = $listenerEvidence.uid", probe)
        self.assertIn("listenerPodIP = $listenerEvidence.podIP", probe)
        self.assertIn("$octets[1] -eq 244", probe)
        self.assertIn("$octets[1] -ge 96 -and $octets[1] -le 111", probe)
        self.assertIn("Assert-QsIpAddress 'target Pod' $target.status.podIP Pod", probe)
        self.assertIn("Assert-QsIpAddress 'sibling Pod' $sibling.status.podIP Pod", probe)
        self.assertIn("Assert-QsIpAddress 'source Pod' $source.status.podIP Pod", probe)
        self.assertIn("Assert-QsIpAddress 'paymentservice ClusterIP' $service.spec.clusterIP Service", probe)
        self.assertIn("# Keep packet destinations inside the disposable kind cluster's configured CIDRs.", probe)
        self.assertIn("CNI probe identity, address, Pod-state, EndpointSlice and container-restart self-tests passed.", probe)
        kind_config = read_yaml(ROOT / "kustomize/overlays/onprem/kind-cluster.yaml")
        self.assertEqual(kind_config["networking"]["podSubnet"], "10.244.0.0/16")
        self.assertEqual(kind_config["networking"]["serviceSubnet"], "10.96.0.0/12")
        verifier = (ROOT / "src/ai-agent-orchestrator/qshield/mcp/k8s_server.py").read_text(encoding="utf-8")
        self.assertIn('endpoint.target_ref.kind != "Pod" or not endpoint.target_ref.uid', verifier)
        self.assertIn("payment Service EndpointSlice contains an unattributed endpoint", verifier)
        self.assertIn("set(endpoint_addresses) != live_addresses", verifier)
        self.assertIn("payment Service EndpointSlice addresses do not match the live sibling Pod IPs", verifier)
        self.assertIn("def _require_live_quarantined_payment_pod", verifier)
        self.assertIn("getattr(pod.metadata, \"deletion_timestamp\", None) is not None", verifier)
        self.assertIn("pod.status.phase != \"Running\"", verifier)
        self.assertIn("not containers or not all(container.ready for container in containers)", verifier)

    def test_cni_packet_probe_revalidates_exact_pods_after_traffic(self):
        probe = (ROOT / "scripts/test-local-cni-enforcement.ps1").read_text(encoding="utf-8")
        end_to_end = probe.split("Assert-QsConnected 'sibling' 'server'", 1)[1]
        for name, app, state in (
            ("target", "paymentservice", "quarantined"),
            ("sibling", "paymentservice", "active"),
            ("source", "qshield-packet-probe", "active"),
        ):
            call = f"Assert-QsPodUnchanged -Name '{name}' -App '{app}' -NetworkState '{state}'"
            self.assertIn(call, end_to_end)
        self.assertLess(end_to_end.index("Assert-QsPodUnchanged -Name 'target'"), end_to_end.index("'endpointslices'"))
        self.assertIn("$Current.metadata.uid -cne $Expected.metadata.uid", probe)
        self.assertIn("$Current.status.podIP -cne $Expected.status.podIP", probe)
        self.assertIn("$Expected.metadata.deletionTimestamp -or $current.metadata.deletionTimestamp", probe)
        self.assertIn("!$Expected.spec.nodeName -or $Current.spec.nodeName -cne $Expected.spec.nodeName", probe)
        self.assertIn("function Test-QsPodSnapshotUnchanged", probe)
        self.assertIn("CNI probe accepted a Pod with a deletion timestamp.", probe)
        self.assertIn("CNI probe accepted a Pod whose node assignment changed.", probe)
        self.assertIn("$Current.status.phase -cne 'Running'", probe)

    def test_dast_pqc_workflow_tests_hybrid_tls_in_local_containers_only(self):
        workflow = read_yaml(WORKFLOWS / "dast-pqc-verify.yaml")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertTrue({"push", "pull_request", "workflow_dispatch"} <= workflow["on"].keys())
        self.assertEqual(workflow["on"]["push"]["branches"], ["main"])
        for event in ("push", "pull_request"):
            self.assertIn("security/pqc_evidence.py", workflow["on"][event]["paths"])
            self.assertIn("security/tests/test_controls.py", workflow["on"][event]["paths"])
        steps = workflow["jobs"]["local-pqc"]["steps"]
        checkout, = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(checkout["with"]["persist-credentials"], "false")
        self.assertRegex(checkout["uses"], r"^[^@\s]+@[0-9a-f]{40}$")
        python_setup, = [step for step in steps if step.get("uses", "").startswith("actions/setup-python@")]
        self.assertEqual(python_setup["with"]["python-version"], "3.14.7")
        self.assertRegex(python_setup["uses"], r"^[^@\s]+@[0-9a-f]{40}$")
        handshake = next(step for step in steps if step.get("id") == "handshake")["run"]
        self.assertIn(
            "ghcr.io/aquasecurity/trivy:0.61.1@sha256:91bcccab7cb503127b0d792db7c652c4e556c9ff30eeb0908b6ae1980d7727ad",
            handshake,
        )
        self.assertLess(handshake.index("docker save --output"), handshake.index("image --input /image.tar"))
        self.assertIn("--format cyclonedx --output /reports/pqc-image.cdx.json", handshake)
        self.assertIn('sha256sum "$trivy_reports/pqc-image.cdx.json"', handshake)
        self.assertLess(handshake.index("image --input /image.tar"), handshake.index("docker run --detach"))
        self.assertIn("--severity HIGH,CRITICAL --exit-code 1", handshake)
        self.assertIn("trivy-pqc.sarif", handshake)
        self.assertIn("sha256sum \"$image_archive\"", handshake)
        self.assertIn('pqc-handshake-evidence.json', handshake)
        self.assertIn("python security/pqc_evidence.py", handshake)
        report_builder = (ROOT / "security/pqc_evidence.py").read_text(encoding="utf-8")
        for required in (
            '"schema": "quantumshield.pqc-handshake-evidence.v1"',
            '"scope": "ci_local_container"',
            '"hybrid_group": HYBRID_GROUP', '"classical_group": CLASSICAL_GROUP',
            '"classical_only_rejected": True', '"runtime_deployment_verified": False',
        ):
            self.assertIn(required, report_builder)
        scan_artifact, = [step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]
        self.assertEqual(scan_artifact["if"], "always()")
        self.assertEqual(scan_artifact["with"]["retention-days"], "7")
        self.assertIn("quantumshield-pqc-trivy-", scan_artifact["with"]["path"])
        self.assertIn('/reports/trivy-pqc.sarif', json.dumps(steps))
        self.assertIn('"$trivy_reports/pqc-image.cdx.json"', handshake)
        self.assertIn('"$trivy_reports/pqc-handshake-evidence.json"', handshake)
        self.assertIn('chmod 0400 "$tls_dir/tls.key"', handshake)
        self.assertIn('chmod 0444 "$tls_dir/tls.crt"', handshake)
        for required in (
            "docker build", "--read-only", "--user", "127.0.0.1:8443:8443",
            "X25519MLKEM768", "-groups X25519", "handshake failure",
            "-verify 3", "-verify_return_error", "-verify_hostname localhost", "-CAfile /tmp/tls.crt",
            "nuclei_3.11.1_linux_amd64.zip", "-validate", "-duc", "-ni", "-vv",
            "-jsonl", "if [ -s \"$nuclei_findings\" ]", "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6",
            "security/nuclei/pqc-nginx.yaml", "https://127.0.0.1:8443",
        ):
            self.assertIn(required, handshake)
        self.assertNotIn("-insecure", handshake)
        nuclei_template = read_yaml(ROOT / "security/nuclei/pqc-nginx.yaml")
        self.assertEqual(nuclei_template["id"], "qshield-nginx-exposure")
        self.assertIn("nginx/[0-9.]", json.dumps(nuclei_template))
        self.assertIn("__qshield_dast_missing_route_7d5c6c4a__", json.dumps(nuclei_template))
        nginx_config = (ROOT / "kustomize/components/pqc-nginx/nginx.conf").read_text(encoding="utf-8")
        self.assertIn("server_tokens off;", nginx_config)
        self.assertIn('location = / { default_type text/plain; return 200', nginx_config)
        self.assertIn("location / { return 404; }", nginx_config)
        for forbidden in (
            "secrets.", "aws-actions/configure-aws-credentials", "google-github-actions/auth",
            "kubectl apply", "terraform apply", "docker push",
        ):
            self.assertNotIn(forbidden, json.dumps(workflow))

    def test_pqc_handshake_receipt_binds_archive_and_both_protocol_results(self):
        self.require_temporary_file_access()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "image.tar"
            hybrid = root / "hybrid.txt"
            classical = root / "classical.txt"
            archive.write_bytes(b"oci archive fixture")
            hybrid.write_text("Verification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\n", encoding="utf-8")
            classical.write_text("tlsv1 alert handshake failure\n", encoding="utf-8")

            report = build_pqc_handshake_evidence("b" * 40, archive, hybrid, classical,
                                                  observed_at_utc="2026-12-10T12:00:00Z")
            report_path = root / "pqc-handshake-evidence.json"
            write_report(report_path, report)
            with self.assertRaises(FileExistsError):
                write_report(report_path, report)
            written_report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(written_report["schema"], "quantumshield.pqc-handshake-evidence.v1")
        self.assertEqual(report["scope"], "ci_local_container")
        self.assertEqual(report["source_revision"], "b" * 40)
        self.assertEqual(report["image_archive_sha256"], hashlib.sha256(b"oci archive fixture").hexdigest())
        self.assertEqual(report["hybrid_group"], "X25519MLKEM768")
        self.assertTrue(report["certificate_chain_verified"])
        self.assertTrue(report["classical_only_rejected"])
        self.assertFalse(report["runtime_deployment_verified"])

    def test_pqc_handshake_receipt_rejects_unverified_or_ambiguous_results(self):
        self.require_temporary_file_access()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "image.tar"
            hybrid = root / "hybrid.txt"
            classical = root / "classical.txt"
            archive.write_bytes(b"oci archive fixture")
            hybrid.write_text("Negotiated TLS1.3 group: X25519MLKEM768\n", encoding="utf-8")
            classical.write_text("tlsv1 alert handshake failure\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                build_pqc_handshake_evidence("b" * 40, archive, hybrid, classical)

            hybrid.write_text("Verification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\n", encoding="utf-8")
            classical.write_text("Connection refused\n", encoding="utf-8")

            with self.assertRaises(ValueError):
                build_pqc_handshake_evidence("b" * 40, archive, hybrid, classical)
            classical.write_text("tlsv1 alert handshake failure\nNegotiated TLS1.3 group: X25519\n",
                                 encoding="utf-8")
            with self.assertRaises(ValueError):
                build_pqc_handshake_evidence("b" * 40, archive, hybrid, classical)
            with self.assertRaises(ValueError):
                build_pqc_handshake_evidence("b" * 39, archive, hybrid, classical)

    def test_cni_packet_manifest_and_cleanup_contract(self):
        workflow = read_yaml(WORKFLOWS / "quantumshield-cni-ci.yaml")
        steps = workflow["jobs"]["cni-packet-smoke"]["steps"]
        diagnostics = next(step for step in steps if step.get("name") == "Capture CNI diagnostics on failure")
        evidence_upload = next(step for step in steps if step.get("name") == "Upload successful CNI packet evidence")
        cleanup = next(step for step in steps if step.get("name") == "Delete the ephemeral runner cluster")
        self.assertEqual(diagnostics["if"], "failure()")
        self.assertLess(steps.index(diagnostics), steps.index(cleanup))
        for command in ("get nodes", "get pods -A", "get networkpolicies -A", "get endpointslices -A", "get events -A", "logs -n kube-system daemonset/cilium"):
            self.assertIn(command, diagnostics["run"])
        self.assertEqual(cleanup["if"], "always()")
        self.assertEqual(evidence_upload["if"], "always()")
        self.assertIn("quantumshield-cni-packet-evidence.json", evidence_upload["with"]["path"])
        self.assertEqual(evidence_upload["with"]["retention-days"], "7")
        self.assertIn('if [ -f "$ownership" ] && [ "$(cat "$ownership")" = "kind-quantumshield|$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" ]', cleanup["run"])
        self.assertIn("kind delete cluster --name quantumshield", cleanup["run"])
        self.assertNotIn("secrets.", json.dumps(workflow))
        self.assertNotIn("id-token: write", json.dumps(workflow))

        manifest = list(yaml.safe_load_all(
            (ROOT / "kustomize/security/cni-packet-smoke.yaml").read_text(encoding="utf-8")
        ))
        objects = {(doc["kind"], doc["metadata"]["name"]): doc for doc in manifest}
        target = objects["Pod", "target"]
        sibling = objects["Pod", "sibling"]
        source = objects["Pod", "source"]
        digest = "busybox:1.38.0@sha256:dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616"
        contracts = (ROOT / "src/ai-agent-orchestrator/qshield/contracts.py").read_text(encoding="utf-8")
        probe_script = (ROOT / "scripts/probe-quarantine.ps1").read_text(encoding="utf-8")
        self.assertIn('probe_image_sha256: Literal["dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616"]', contracts)
        self.assertIn("$ProbeImageDigest = 'dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616'", probe_script)
        self.assertEqual(target["metadata"]["labels"]["quantumshield.io/network-state"], "quarantined")
        self.assertEqual(sibling["metadata"]["labels"]["quantumshield.io/network-state"], "active")
        self.assertEqual(source["metadata"]["labels"]["app"], "qshield-packet-probe")
        for pod in (target, sibling, source):
            container, = pod["spec"]["containers"]
            self.assertEqual(container["image"], digest)
            self.assertEqual(
                container["readinessProbe"]["exec"]["command"],
                ["/bin/sh", "-c", 'nc -z -w 1 127.0.0.1 15005'],
            )
            self.assertFalse(pod["spec"]["automountServiceAccountToken"])
            self.assertTrue(pod["spec"]["securityContext"]["runAsNonRoot"])
            self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        service = objects["Service", "paymentservice"]["spec"]
        self.assertEqual(service["selector"]["quantumshield.io/network-state"], "active")
        policies = {doc["metadata"]["name"]: doc for doc in manifest if doc["kind"] == "NetworkPolicy"}
        self.assertEqual(policies["default-deny"]["spec"]["policyTypes"], ["Ingress", "Egress"])
        control = yaml.safe_load((ROOT / "kustomize/security/cni-quarantined-target-control.yaml").read_text(encoding="utf-8"))
        self.assertEqual(control["metadata"]["namespace"], "qshield-cni-smoke")
        self.assertEqual(control["spec"]["podSelector"]["matchLabels"], {
            "app": "paymentservice", "quantumshield.io/network-state": "quarantined",
        })
        self.assertEqual(control["spec"]["policyTypes"], ["Ingress", "Egress"])
        for kustomization in (ROOT / "kustomize").rglob("kustomization.yaml"):
            self.assertNotIn("cni-quarantined-target-control.yaml", kustomization.read_text(encoding="utf-8"))
        policies[control["metadata"]["name"]] = control
        for name, policy in policies.items():
            if name == "default-deny":
                continue
            spec = policy["spec"]
            if name == "quarantined-target-positive-control":
                for direction, peer_key in (("ingress", "from"), ("egress", "to")):
                    rule, = spec[direction]
                    self.assertEqual(rule[peer_key][0]["podSelector"]["matchLabels"], {
                        "app": "qshield-packet-probe", "quantumshield.io/network-state": "active",
                    })
                    self.assertEqual(rule["ports"], [{"port": 15005, "protocol": "TCP"}])
                continue
            self.assertEqual(spec["podSelector"]["matchLabels"]["quantumshield.io/network-state"], "active")
            for direction, peer_key in (("ingress", "from"), ("egress", "to")):
                for rule in spec.get(direction, []):
                    for peer in rule[peer_key]:
                        if name == "active-packet-probe":
                            self.assertEqual(peer["podSelector"]["matchLabels"], {"app": "paymentservice"})
                            self.assertEqual(rule["ports"], [{"port": 15005, "protocol": "TCP"}])
                            continue
                        self.assertEqual(
                            peer["podSelector"]["matchLabels"]["quantumshield.io/network-state"],
                            "active",
                            f"{name} {direction} peer must exclude quarantined Pods",
                        )
        self.assertEqual(
            policies["active-packet-probe"]["spec"]["egress"][0]["to"][0]["podSelector"]["matchLabels"],
            {"app": "paymentservice"},
        )
        script = (ROOT / "scripts/test-local-cni-enforcement.ps1").read_text(encoding="utf-8")
        guide = (ROOT / "docs/guides/02-onprem-setup-guide.md").read_text(encoding="utf-8")
        self.assertIn("DefaultParameterSetName = 'SelfTest'", script)
        self.assertIn("[Parameter(Mandatory, ParameterSetName = 'Live')][string] $ReportPath", script)
        self.assertIn("-ReportPath", steps[next(i for i, step in enumerate(steps) if step.get("name") == "Probe real ingress, egress and Service selection")]["run"])
        self.assertIn("CNI evidence report must be outside the source repository.", script)
        self.assertIn("[IO.File]::Move($temporaryPath, $Path)", script)
        self.assertIn("$namespaceRemoved = $true", script)
        self.assertIn("listenerReadyBeforeAndAfter = $true", script)
        self.assertIn("daemonSetUid = [string]$ciliumDaemonSet.metadata.uid", script)
        self.assertIn("$ciliumUpdated -ne $ciliumDesired", script)
        self.assertIn("$ciliumUnavailable -ne 0", script)
        self.assertIn("probeScriptSha256 = (Get-FileHash -LiteralPath $PSCommandPath", script)
        self.assertIn("smokeManifestSha256 = (Get-FileHash -LiteralPath $manifest", script)
        self.assertIn("function ConvertTo-QsPodEvidence", script)
        self.assertIn("containers = @($Pod.status.containerStatuses", script)
        self.assertIn("pods = [ordered]@{", script)
        self.assertIn("initial = $script:probePodEvidence", script)
        self.assertIn("final = $script:finalPodEvidence", script)
        self.assertIn("probeCount = $script:probeResults.Count", script)
        self.assertIn("-ReportPath $cniEvidencePath", guide)
        self.assertIn("not a cryptographic signature", guide)
        self.assertIn("if ($Context -cne 'kind-quantumshield')", script)
        self.assertIn('$namespace = "qshield-cni-smoke-$suffix"', script)
        self.assertIn("'create', '--save-config', '-f', $namespaceManifest, '-o', 'json'", script)
        self.assertIn("'quantumshield.io/owner' = $suffix", script)
        self.assertIn("$owned.metadata.labels.'quantumshield.io/owner' -eq $suffix", script)
        self.assertIn("get', 'namespace', $namespace, '-o', 'json'", script)
        self.assertIn("$candidateUid = [string]$createdNamespace.metadata.uid", script)
        self.assertIn("if ([guid]::TryParse($candidateUid, [ref]$parsedNamespaceUid)) { $namespaceUid = $candidateUid }", script)
        self.assertIn("$namespaceUid = $null\n        try {", script)
        self.assertIn("Replace('qshield-cni-smoke', $namespace)", script)
        self.assertIn("$controlManifest = Join-Path $root 'kustomize/security/cni-quarantined-target-control.yaml'", script)
        self.assertIn("quantumshield.io/owner: $suffix", script)
        self.assertIn("2> $stderrPath", script)
        self.assertIn("if ($stderr.Count) { Write-Warning", script)
        self.assertNotIn("@Arguments 2>&1", script)
        self.assertIn("FilePath = $kubectlPath", script)
        self.assertIn("Start-Process @startOptions", script)
        self.assertIn("if ($env:OS -eq 'Windows_NT') { $startOptions.WindowStyle = 'Hidden' }", script)
        delete_helper = (ROOT / "scripts/local-kube-delete.ps1").read_text(encoding="utf-8")
        self.assertIn("$proxyOutput = Get-Content -LiteralPath $stdoutPath -Raw", delete_helper)
        self.assertIn("if ($null -eq $proxyOutput) { $proxyOutput = '' }", delete_helper)
        self.assertIn("if ($env:OS -eq 'Windows_NT') { $startOptions.WindowStyle = 'Hidden' }", delete_helper)
        self.assertIn("Invoke-RestMethod -Method Delete", script)
        self.assertIn("$null = Invoke-RestMethod -Method Delete", script)
        self.assertNotIn("$result.status -ne 'Success'", script)
        self.assertIn("preconditions = @{ uid = $Uid }", script)
        namespace_cleanup = script.split("$deadline = [DateTime]::UtcNow.AddMinutes(2)", 1)[1].split("} finally {", 1)[0]
        self.assertIn('Invoke-RestMethod -Method Get -Uri "$proxyUri/api/v1/namespaces/$Name"', namespace_cleanup)
        self.assertIn("$current.metadata.uid -cne $Uid", namespace_cleanup)
        self.assertIn("if ($statusCode -eq 404) { return }", namespace_cleanup)
        self.assertNotIn("kubectl \"--context=$Context\" get namespace", namespace_cleanup)
        self.assertIn("--accept-paths=$acceptPath", script)
        self.assertNotIn("$applyAttempted", script)
        self.assertNotIn("'delete', 'namespace'", script)
        self.assertIn("$code -ne 1", script)
        self.assertIn("$code -ne 0", script)
        listener_check = script.split("function Assert-QsListener", 1)[1].split("function Assert-QsBlocked", 1)[0]
        self.assertIn("nc -z -w 1 127.0.0.1 15005", listener_check)
        self.assertIn("printf %s QS_LISTENER_READY", listener_check)
        self.assertIn("printf %s QS_LISTENER_ABSENT", listener_check)
        self.assertIn("QS_LISTENER_READY", listener_check)
        self.assertIn("QS_LISTENER_ABSENT", listener_check)
        self.assertIn("if (!$WaitForReady) { throw", listener_check)
        blocked_probe = script.split("function Assert-QsBlocked", 1)[1].split("function Assert-QsIpAddress", 1)[0]
        pre_probe_listener = "Assert-QsListener $ListenerPodName $ListenerContainer $true"
        post_probe_listener = "Assert-QsListener $ListenerPodName $ListenerContainer $false"
        self.assertEqual(blocked_probe.count("Assert-QsListener $ListenerPodName $ListenerContainer"), 2)
        self.assertLess(blocked_probe.index(pre_probe_listener), blocked_probe.index("$code = Invoke-QsTcpProbe"))
        self.assertIn('if ($code -eq 0) { throw "FAIL: TCP probe', blocked_probe)
        self.assertGreater(blocked_probe.index(post_probe_listener), blocked_probe.index("if ($code -ne 1)"))
        connected_probe = script.split("function Assert-QsConnected", 1)[1].split("$namespaceUid = $null", 1)[0]
        self.assertLess(connected_probe.index("Assert-QsListener $ListenerPodName $ListenerContainer $true"),
                        connected_probe.index("$code = Invoke-QsTcpProbe"))
        ingress_control = "Assert-QsConnected 'source' 'probe' $target.status.podIP 'target' 'server'"
        egress_control = "Assert-QsConnected 'target' 'server' $source.status.podIP 'source' 'probe'"
        blocked_ingress = "Assert-QsBlocked 'source' 'probe' $target.status.podIP 'target' 'server'"
        blocked_egress = "Assert-QsBlocked 'target' 'server' $source.status.podIP 'source' 'probe'"
        self.assertEqual(script.count(ingress_control), 2)
        self.assertEqual(script.count(egress_control), 2)
        self.assertEqual(script.count(blocked_ingress), 2)
        self.assertEqual(script.count(blocked_egress), 3)
        self.assertLess(script.index(ingress_control), script.index(blocked_ingress))
        self.assertGreater(script.rindex(ingress_control), script.index(blocked_ingress))
        self.assertIn("'delete', 'networkpolicy', 'quarantined-target-positive-control'", script)
        self.assertIn("$deadline = [DateTime]::UtcNow.AddSeconds(15)", script)
        self.assertNotIn("Assert-QsConnected 'target' 'server' $target.status.podIP 'target' 'server'", script)
        self.assertIn("Assert-QsConnected 'source' 'probe' $service.spec.clusterIP 'sibling' 'server'", script)
        self.assertIn("'get', 'endpointslices', '-n', $namespace", script)
        self.assertIn("Assert-QsServiceEndpoint $currentEndpoints $sibling.metadata.uid $sibling.status.podIP", script)
        self.assertIn("paymentservice EndpointSlice did not publish the live ready sibling within 30 seconds.", script)
        self.assertNotIn("'endpoints/paymentservice'", script)
        self.assertIn("targetRef.kind -cne 'Pod'", script)
        self.assertIn("targetRef.uid -cne $ExpectedUid", script)
        self.assertIn("Assert-QsServiceEndpoint $endpoints $sibling.metadata.uid $sibling.status.podIP", script)
        self.assertIn("if ($Endpoints.Count -ne 1)", script)
        self.assertIn("$addresses[0] -cne $ExpectedIp", script)
        self.assertIn("$endpoint.conditions.ready -ne $true", script)

    def test_local_orchestrator_tests_require_the_committed_offline_lock(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        for workflow in (
            "ci-pr.yaml", "ci-main.yaml", "helm-chart-ci.yaml", "kubevious-manifests-ci.yaml",
            "kustomize-build-ci.yaml", "quantumshield-ci.yaml",
            "quantumshield-aws-foundation-audit.yaml", "quantumshield-cni-ci.yaml",
            "dast-pqc-verify.yaml", "terraform-validate-ci.yaml",
        ):
            self.assertIn(f"'.github/workflows/{workflow}'", validator)
        self.assertIn("'uv.lock'", validator)
        self.assertIn("uv.lock is missing; generate and commit the project lock", validator)
        self.assertIn("UV_CACHE_DIR = $env:UV_CACHE_DIR", validator)
        self.assertIn("$env:UV_CACHE_DIR = Join-Path $orchestratorDir '.uv-cache'", validator)
        self.assertIn("'run','--offline','--locked','--extra','dev','pytest'", validator)
        self.assertIn("host Python is not used as a substitute", validator)
        self.assertIn("Get-QsCheckFailureStatus $outputText", validator)
        self.assertIn("ModuleNotFoundError: No module named 'yaml'`nadditional output", validator)
        self.assertIn("Error: Module not installed", validator)
        go_resolver = validator.split("function Resolve-QsGoExecutable", 1)[1].split("function Invoke-QsGoModuleChecks", 1)[0]
        self.assertIn('toolchain@v0.0.1-go$required.windows-amd64/bin/go.exe', go_resolver)
        self.assertIn("[version]$installedMatch.Groups[1].Value -ge $required", go_resolver)
        self.assertIn("catch {\n            continue", go_resolver)
        go_check = validator.split("function Invoke-QsGoModuleChecks", 1)[1].split("function Invoke-QsKustomizeContractTests", 1)[0]
        self.assertIn("No compatible Go toolchain is installed or present in the local module cache", go_check)
        self.assertIn("'BLOCKED' 'No compatible Go toolchain", go_check)
        self.assertIn("PVC state-volume quarantine guard fixtures", validator)
        compact_validator = re.sub(r"\s+", "", validator)
        self.assertIn('Invoke-LocalCheck"Terraformcontracttests$RootName"\'terraform\'@(\'test\',\'-no-color\')$TfRoot', compact_validator)
        self.assertIn('Add-Result "Terraform contract tests $RootName" \'BLOCKED\'', validator)
        terraform_check = validator.split("function Invoke-QsTerraformCachedChecks", 1)[1].split("if ($SelfTest)", 1)[0]
        self.assertIn("filesystem_mirror {", terraform_check)
        self.assertNotIn("direct {", terraform_check)
        terraform_init = "Invoke-LocalCheck \"Terraform init $RootName\" 'terraform' @('init','-backend=false','-get=false','-input=false','-lockfile=readonly') $TfRoot"
        terraform_validate = "Invoke-LocalCheck \"Terraform validate $RootName\" 'terraform' @('validate','-no-color') $TfRoot"
        terraform_tests = "Invoke-LocalCheck \"Terraform contract tests $RootName\" 'terraform' @('test','-no-color') $TfRoot"
        self.assertIn(terraform_init, terraform_check)
        self.assertLess(terraform_check.index(terraform_init), terraform_check.index(terraform_validate))
        self.assertLess(terraform_check.index(terraform_validate), terraform_check.index(terraform_tests))
        self.assertIn("Terraform initialization did not pass; validation/test was not attempted.", terraform_check)
        self.assertIn("$env:CHECKPOINT_DISABLE = '1'", terraform_check)

        workflow = read_yaml(WORKFLOWS / "quantumshield-ci.yaml")
        self.assertEqual(workflow["on"]["push"]["branches"], ["main"])
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        steps = workflow["jobs"]["verify"]["steps"]
        unit = next(step for step in steps if step.get("id") == "unit")
        setup_uv = next(step for step in steps if step.get("uses", "").startswith("astral-sh/setup-uv@"))
        self.assertEqual(setup_uv["with"]["version"], "0.11.13")
        self.assertIn("uv export --locked --no-dev --no-emit-project", unit["run"])
        self.assertIn('diff -u "$RUNNER_TEMP/requirements.committed" "$RUNNER_TEMP/requirements.body"', unit["run"])
        self.assertIn("uv run --locked --extra dev pytest", unit["run"])
        pyproject = tomllib.loads((ROOT / "src/ai-agent-orchestrator/pyproject.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((ROOT / "src/ai-agent-orchestrator/uv.lock").read_text(encoding="utf-8"))
        package_versions = {package["name"]: package["version"] for package in lock["package"]}
        self.assertEqual(pyproject["project"]["dependencies"][0], "cryptography==50.0.2")
        self.assertEqual(package_versions["cryptography"], "50.0.2")
        self.assertEqual(package_versions["presidio-anonymizer"], "2.2.366")
        dockerfile = (ROOT / "src/ai-agent-orchestrator/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY requirements.lock ./", dockerfile)
        self.assertIn("--no-deps --require-hashes -r requirements.lock", dockerfile)
        self.assertIn(
            "cgr.dev/chainguard/glibc-dynamic:latest@sha256:8d154854285799e1f29d173513103a977f92d5445dd67477cda6d81c63f6042d",
            dockerfile,
        )
        self.assertIn("/usr/local/lib/python3.14/site-packages/pip", dockerfile)
        requirements = (ROOT / "src/ai-agent-orchestrator/requirements.lock").read_text(encoding="utf-8")
        self.assertIn("cryptography==50.0.2", requirements)
        self.assertIn("--hash=sha256:", requirements)

    def test_pvc_restart_acceptance_refuses_active_payment_quarantine(self):
        script = (ROOT / "scripts/test-local-state-volume.ps1").read_text(encoding="utf-8")
        guide = (ROOT / "docs/guides/02-onprem-setup-guide.md").read_text(encoding="utf-8")
        self.assertIn("function Assert-QsPaymentPodsSafeForRestart", script)
        self.assertIn("$state -ceq 'quarantined'", script)
        self.assertIn("$_.status.phase -ceq 'Running'", script)
        self.assertIn("$_.ready -eq $true", script)
        self.assertIn("Name = 'not-ready'", script)
        self.assertIn("active Running/Ready payment replica", guide)
        self.assertIn("before writing a random mode-0600 marker", guide)
        self.assertIn("scripts/test-state-volume-guard.ps1", (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8"))
        first_guard = script.index("Assert-QsNoPaymentQuarantine\n$uidBefore")
        marker_write = script.index("$result = Invoke-QsKubectl", first_guard)
        self.assertLess(first_guard, marker_write)
        marker_created = script.index("marker-created")
        second_guard = script.index("Assert-QsNoPaymentQuarantine", marker_created)
        restart = script.index("rollout', 'restart', 'deployment/ai-agent-orchestrator", second_guard)
        self.assertLess(second_guard, restart)

    def test_offline_validator_runs_local_semgrep_crypto_fixtures(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        workflow = (WORKFLOWS / "quantumshield-ci.yaml").read_text(encoding="utf-8")
        self.assertIn("verify_fixture_results.py", validator)
        self.assertIn("'--json'", validator)
        self.assertIn("security/semgrep/tests/weak-crypto.go,target=/fixture/weak-crypto.go,readonly", workflow)
        self.assertIn("semgrep scan --metrics=off --json --config /fixture/weak-crypto.yaml /fixture/weak-crypto.go", workflow)
        self.assertIn("verify_fixture_results.py", workflow)

    def test_offline_validator_scans_source_dependencies_without_db_updates(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        compact_validator = re.sub(r"\s+", "", validator)
        workflow = (WORKFLOWS / "quantumshield-ci.yaml").read_text(encoding="utf-8")
        self.assertIn("Trivy source dependency scan (cached database only)", validator)
        for fragment in ("--offline-scan", "--skip-db-update", "--skip-java-db-update", "'src'"):
            self.assertIn(fragment, validator)
        self.assertIn("0.61.1 to match CI", validator)
        self.assertIn("fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1", workflow)

    def test_offline_validator_scans_terraform_with_cached_trivy_checks(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        compact_validator = re.sub(r"\s+", "", validator)
        workflow = (WORKFLOWS / "quantumshield-ci.yaml").read_text(encoding="utf-8")
        self.assertIn("Trivy Terraform config scan (cached checks only)", validator)
        for fragment in ("'config'", "--skip-check-update", "terraform/aws"):
            self.assertIn(fragment, validator)
        self.assertIn('"$TRIVY" config --format sarif', workflow)

    def test_offline_validator_scans_rendered_kustomize_overlays_without_cluster_mutation(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        workflow = (WORKFLOWS / "quantumshield-ci.yaml").read_text(encoding="utf-8")
        self.assertIn("    Invoke-QsRenderedKustomizeConfigScans\n", validator)
        rendered_scan = validator.split("function Invoke-QsRenderedKustomizeConfigScans", 1)[1].split(
            "if ($SelfTest)", 1
        )[0]
        overlays = (
            "kustomize/overlays/onprem",
            "kustomize/overlays/pqc-nginx",
            "kustomize/overlays/ambient-pqc-nginx",
            "kustomize/overlays/onprem-cloudflare",
            "kustomize/overlays/onprem-minio",
            "kustomize",
            "kustomize/overlays/aws",
            "kustomize/overlays/aws-cloudflare",
            "kustomize/overlays/security-ops",
        )
        for overlay in overlays:
            self.assertIn(f"Path = '{overlay}'", rendered_scan)
            self.assertIn(f"kubectl kustomize {overlay}", workflow)
        self.assertIn("& $kubectl.Source kustomize $overlay.Path", rendered_scan)
        self.assertIn("Invoke-QsPinnedTrivyCheck", rendered_scan)
        self.assertIn("'config','--skip-check-update','--severity','HIGH,CRITICAL'", rendered_scan)
        self.assertNotIn("kubectl apply", rendered_scan)
        self.assertNotIn("kubectl delete", rendered_scan)
        self.assertIn(
            "Invoke-LocalCheck 'Security-ops Kustomize render' 'kubectl' "
            "@('kustomize','kustomize/overlays/security-ops')",
            validator,
        )

    def test_offline_validator_validates_falco_rules_without_loading_a_driver(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        self.assertIn(
            "Invoke-LocalCheck 'Falco rule validation' 'falco' @('--validate','kustomize/security/falco/rules.yaml')",
            validator,
        )

    def test_python_security_contracts_do_not_depend_on_bash(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        self.assertIn(
            "Invoke-LocalCheck 'Security contract tests' 'python' "
            "@('-m','unittest','discover','-s','security/tests')",
            validator,
        )
        self.assertNotIn("bash is unavailable; release-input boundary checks cannot run.", validator)

    def test_observability_spec_describes_signed_runtime_readiness_scoring(self):
        spec = (ROOT / "docs/specs/06-ai-agent-observability.md").read_text(encoding="utf-8").lower()
        self.assertIn("inventory coverage phản ánh các thành phần được khai báo trong cbom", spec)
        self.assertIn("readiness report ml-dsa-65 đã xác minh chữ ký và trust pin", spec)
        self.assertIn("thiếu report, proof, trust hoặc subject match thì runtime score và runtime coverage bằng 0", spec)
        self.assertIn("không phải admission hay containment gate", spec)
        self.assertNotIn("điểm phản ánh evidence khai báo", spec)

    def test_local_validator_runs_redacted_gitleaks_and_hadolint_for_owned_images(self):
        validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        self.assertIn(
            "Invoke-LocalCheck 'Secret scan (redacted)' 'gitleaks' @('dir','--redact','.')",
            validator,
        )
        for dockerfile in (
            "src/frontend/Dockerfile",
            "src/checkoutservice/Dockerfile",
            "src/productcatalogservice/Dockerfile",
            "src/shippingservice/Dockerfile",
            "src/ai-agent-orchestrator/Dockerfile",
            "kustomize/components/pqc-nginx/Dockerfile",
        ):
            self.assertIn(dockerfile, validator)
        self.assertIn("Invoke-LocalCheck 'QuantumShield Dockerfile lint' 'hadolint'", validator)

    def test_go_service_runtime_images_are_explicitly_nonroot_distroless(self):
        for service in ("checkoutservice", "frontend", "productcatalogservice", "shippingservice"):
            dockerfile = (ROOT / f"src/{service}/Dockerfile").read_text(encoding="utf-8")
            runtime_from = dockerfile.rsplit("\nFROM ", 1)[-1].splitlines()[0]
            self.assertRegex(
                runtime_from,
                r"^gcr\.io/distroless/static-debian13:nonroot@sha256:[0-9a-f]{64}$",
                service,
            )
            runtime_stage = dockerfile.rsplit("\nFROM ", 1)[-1]
            self.assertIn("USER nonroot:nonroot", runtime_stage, service)

    def test_orchestrator_runtime_omits_unused_python_installers(self):
        dockerfile = (ROOT / "src/ai-agent-orchestrator/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("rm -rf /usr/local/lib/python3.14/ensurepip/_bundled", dockerfile)
        self.assertIn("/usr/local/lib/python3.14/site-packages/pip \\", dockerfile)

    def test_currencyservice_build_uses_headers_bundled_with_pinned_node_image(self):
        for service in ("currencyservice", "paymentservice"):
            dockerfile = (ROOT / f"src/{service}/Dockerfile").read_text(encoding="utf-8")
            self.assertIn("npm_config_nodedir=/usr/local npm install --omit=dev", dockerfile)

    def test_shopping_assistant_renders_catalog_strings_without_html_parsing(self):
        template = (ROOT / "src/frontend/templates/assistant.html").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", template)
        self.assertIn('productName.textContent = product["name"]', template)
        self.assertIn("document.createTextNode(productDescription)", template)
        frontend = ROOT / "src/frontend"
        unsafe_sinks = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write")
        for path in frontend.rglob("*"):
            if not path.is_symlink() and path.is_file() and path.suffix.lower() in {".html", ".js"}:
                source = path.read_text(encoding="utf-8")
                for sink in unsafe_sinks:
                    self.assertNotIn(sink, source, f"unsafe DOM sink {sink} in {path.relative_to(ROOT)}")

    def test_frontend_assistant_proxy_bounds_and_does_not_log_conversation_data(self):
        source = (ROOT / "src/frontend/handlers.go").read_text(encoding="utf-8")
        handler = source.split("func (fe *frontendServer) chatBotHandler", 1)[1].split(
            "func (fe *frontendServer) setCurrencyHandler", 1
        )[0]
        for expected in (
            "http.MaxBytesReader(w, r.Body, shoppingAssistantMaxRequestBytes)",
            "io.LimitReader(res.Body, shoppingAssistantMaxResponseBytes+1)",
            "context.WithTimeout(r.Context(), shoppingAssistantTimeout)",
            "CheckRedirect:",
        ):
            self.assertIn(expected, handler)
        self.assertNotIn("fmt.Printf", handler)

    def test_frontend_http_server_has_bounded_connection_timeouts(self):
        source = (ROOT / "src/frontend/main.go").read_text(encoding="utf-8")
        server = source.split("server := &http.Server{", 1)[1].split("\n\t}", 1)[0]
        for setting in (
            "ReadHeaderTimeout: 5 * time.Second",
            "ReadTimeout:       15 * time.Second",
            "WriteTimeout:      45 * time.Second",
            "IdleTimeout:       60 * time.Second",
            "MaxHeaderBytes:    32 << 10",
        ):
            self.assertIn(setting, server)

    def test_source_dockerfiles_pin_external_bases_and_are_renovate_managed(self):
        cache_directories = {".git", ".pytest_cache", ".uv-cache", ".venv", "__pycache__", "node_modules"}
        dockerfiles = sorted(
            dockerfile
            for dockerfile in (ROOT / "src").rglob("Dockerfile")
            if not cache_directories.intersection(dockerfile.relative_to(ROOT).parts)
        )
        self.assertTrue(dockerfiles)
        for dockerfile in dockerfiles:
            stages = set()
            for line in dockerfile.read_text(encoding="utf-8").splitlines():
                tokens = line.split()
                if not tokens or tokens[0] != "FROM":
                    continue
                image_index = 1
                while tokens[image_index].startswith("--"):
                    image_index += 1
                image = tokens[image_index]
                if image not in stages:
                    self.assertRegex(image, r"@sha256:[0-9a-f]{64}$", str(dockerfile))
                if len(tokens) > image_index + 2 and tokens[image_index + 1].upper() == "AS":
                    stages.add(tokens[image_index + 2])
        renovate = (ROOT / ".github/renovate.json5").read_text(encoding="utf-8")
        self.assertIn("matchManagers: ['dockerfile']", renovate)
        self.assertIn("pinDigests: true", renovate)
        self.assertIn("matchFileNames: ['src/**/Dockerfile']", renovate)

    def test_onprem_guide_creates_namespace_before_optional_cbom(self):
        guide = (ROOT / "docs/guides/02-onprem-setup-guide.md").read_text(encoding="utf-8")
        create_namespace = "kubectl --context=$context create namespace security-ops --dry-run=client -o yaml"
        create_cbom = "kubectl --context=$context -n security-ops create configmap qshield-cbom"
        self.assertLess(guide.index(create_namespace), guide.index(create_cbom))
        self.assertIn("kubectl --context=$context apply -f -", guide[guide.index(create_namespace):guide.index(create_cbom)])

    def test_terraform_ci_lints_validates_and_tests_each_aws_root(self):
        workflow = read_yaml(WORKFLOWS / "terraform-validate-ci.yaml")
        self.assertEqual(set(workflow["on"]), {"push", "pull_request", "workflow_dispatch"})
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        job = workflow["jobs"]["terraform-validate-ci"]
        self.assertEqual(job["strategy"]["matrix"]["root"], ["01-persistent", "02-ephemeral-eks"])
        self.assertEqual(job["defaults"]["run"]["working-directory"], "terraform/aws/${{ matrix.root }}")
        steps = job["steps"]
        self.assertEqual(steps[1]["uses"], "hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e")
        self.assertEqual(steps[1]["with"]["terraform_version"], "1.14.6")
        self.assertEqual(steps[2]["uses"], "terraform-linters/setup-tflint@b480b8fcdaa6f2c577f8e4fa799e89e756bb7c93")
        self.assertEqual(steps[2]["with"]["tflint_version"], "v0.64.0")
        self.assertEqual(steps[2]["with"]["checksums"], "cca9d13e2e1d7a2c627af60ff899a3c9b74212899416aeb96ec764d2ef954537")
        self.assertTrue(steps[2]["with"]["cache"])
        self.assertEqual(steps[2]["with"]["tflint_config_path"], "terraform/aws/.tflint.hcl")
        self.assertEqual(steps[3]["run"], "tflint --init --config=../.tflint.hcl")
        self.assertEqual(steps[3]["env"]["GITHUB_TOKEN"], "${{ github.token }}")
        self.assertEqual(steps[4]["run"], "tflint --config=../.tflint.hcl --format compact")
        self.assertEqual(steps[5]["run"], "terraform fmt -check -recursive")
        self.assertIn("terraform init -backend=false -input=false -lockfile=readonly", steps[6]["run"])
        self.assertEqual(steps[7]["run"], "terraform validate -no-color")
        self.assertEqual(steps[8]["run"], "terraform test -no-color")
        workflow_source = json.dumps(workflow)
        self.assertIn("tflint --init", workflow_source)
        self.assertLess(workflow_source.index("tflint --init"), workflow_source.index("tflint --config=../.tflint.hcl --format compact"))
        local_validator = (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
        self.assertNotIn("tflint --init", local_validator)
        tflint_config = (ROOT / "terraform/aws/.tflint.hcl").read_text(encoding="utf-8")
        self.assertIn('source    = "github.com/terraform-linters/tflint-ruleset-aws"', tflint_config)
        self.assertIn('version   = "0.50.0"', tflint_config)
        self.assertIn('signature = "auto"', tflint_config)
        self.assertIn('rule "aws_provider_missing_default_tags" {\n  enabled = true\n  tags    = ["Project", "Layer"]\n}', tflint_config)
        for rule in ("aws_security_group_inline_rules", "aws_security_group_rule_deprecated"):
            self.assertIn(f'rule "{rule}" {{\n  enabled = true\n}}', tflint_config)
        for root in ("01-persistent", "02-ephemeral-eks"):
            provider_config = (ROOT / f"terraform/aws/{root}/versions.tf").read_text(encoding="utf-8")
            self.assertIn("default_tags", provider_config)
            self.assertIn("Project", provider_config)
            self.assertIn("Layer", provider_config)
        for forbidden in (
            "secrets.", "aws-actions/configure-aws-credentials", "terraform apply", "terraform destroy",
        ):
            self.assertNotIn(forbidden, workflow_source)
        lockfiles = [
            (ROOT / f"terraform/aws/{root}/.terraform.lock.hcl").read_text(encoding="utf-8")
            for root in ("01-persistent", "02-ephemeral-eks")
        ]
        self.assertEqual(lockfiles[0], lockfiles[1])
        self.assertIn('version     = "6.35.0"', lockfiles[0])
        self.assertEqual(lockfiles[0].count('"zh:'), 15)
        eks_source = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
        node_group = eks_source.split('resource "aws_eks_node_group" "spot" {', 1)[1].split("\nresource ", 1)[0]
        self.assertIn("aws_eks_addon.cni", node_group)
        self.assertIn("aws_eks_addon.proxy", node_group)
        terraform_contract = (ROOT / "terraform/aws/02-ephemeral-eks/tests/cluster.tftest.hcl").read_text(encoding="utf-8")
        self.assertIn("!aws_eks_cluster.demo.bootstrap_self_managed_addons", terraform_contract)
        self.assertIn("aws_eks_addon.proxy.addon_version == var.addon_versions.kube_proxy", terraform_contract)
        mock_defaults = terraform_contract.split('\nrun "cluster_defaults" {', 1)[0]
        for addon_version in (
            'vpc_cni = "v1.23.2-eksbuild.12"',
            'kube_proxy = "v1.35.3-eksbuild.69"',
            'coredns = "v1.14.7-eksbuild.35"',
            'ebs_csi = "v1.58.0-eksbuild.1"',
        ):
            self.assertIn(addon_version, mock_defaults)
        aws_guide = (ROOT / "docs/guides/03-aws-terraform-deploy-guide.md").read_text(encoding="utf-8")
        handover = (ROOT / "docs/guides/06-manual-handover-and-deploy-checklist.md").read_text(encoding="utf-8")
        for guide in (aws_guide, handover):
            self.assertIn("aws eks describe-addon-versions", guide)
            self.assertIn("--kubernetes-version 1.35", guide)
            self.assertIn("aws-ebs-csi-driver", guide)
        self.assertIn("do not treat the EBS CSI minimum as a recommendation", aws_guide)
        self.assertIn("ngưỡng này không đủ", handover)

    def test_aws_finops_scripts_are_target_bound_and_interactive(self):
        scripts = {
            name: (ROOT / f"scripts/{name}").read_text(encoding="utf-8")
            for name in ("lib/aws-finops.sh", "aws-start.sh", "aws-stop.sh")
        }
        start = scripts["aws-start.sh"]
        stop = scripts["aws-stop.sh"]
        common = scripts["lib/aws-finops.sh"]
        self.assertIn("aws sts get-caller-identity --region", common)
        self.assertIn("var.foundation.region", common)
        self.assertIn("var.foundation.name", common)
        self.assertIn("var.foundation.evidence_kms_key", common)
        self.assertIn("TF_CLI_ARGS_apply", common)
        self.assertIn("TF_WORKSPACE", common)
        self.assertIn("TF_DATA_DIR", common)
        self.assertIn("qs_require_state_key", common)
        self.assertIn("workspace show", common)
        self.assertIn('quantumshield/02-ephemeral-eks/terraform.tfstate', start + stop)
        self.assertIn('terraform/aws/02-ephemeral-eks', start)
        self.assertIn('terraform/aws/02-ephemeral-eks', stop)
        self.assertNotIn('terraform/aws/01-persistent', start + stop)
        self.assertIn('terraform -chdir="$root" plan -var-file="$var_file"', start)
        self.assertIn('terraform -chdir="$root" apply -var-file="$var_file"', start)
        self.assertIn('terraform -chdir="$root" plan -destroy -var-file="$var_file"', stop)
        self.assertIn('terraform -chdir="$root" destroy -var-file="$var_file"', stop)
        self.assertIn("aws logs describe-log-groups --region \"$region\" --log-group-name-prefix \"$log_group\"", stop)
        self.assertIn('if [[ "$remaining_log_groups" == "0" ]]', stop)
        self.assertIn("PASS: EKS control-plane log group is absent after teardown.", stop)
        self.assertIn("WARNING: EKS control-plane log group may remain or be recreated", stop)
        self.assertNotIn("aws logs delete-log-group", stop)
        self.assertIn('kubectl config view --minify --context "$context"', stop)
        self.assertIn('kubectl --context "$context" -n argocd delete applications.argoproj.io "$app"', stop)
        self.assertIn('for app in quantumshield-aws quantumshield-policies kyverno quantumshield-root', stop)
        self.assertIn("quantumshield-root", stop)
        self.assertNotIn('applications.argoproj.io --all', stop)

        terraform = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
        terraform_test = (ROOT / "terraform/aws/02-ephemeral-eks/tests/cluster.tftest.hcl").read_text(encoding="utf-8")
        self.assertIn('QuantumShieldCluster = local.name', terraform)
        self.assertIn('aws_launch_template.worker.tag_specifications[0].tags["QuantumShieldCluster"] == local.name', terraform_test)
        self.assertIn('aws_launch_template.worker.tag_specifications[1].tags["QuantumShieldCluster"] == local.name', terraform_test)
        self.assertIn('aws_launch_template.worker.tag_specifications[2].tags["QuantumShieldCluster"] == local.name', terraform_test)
        provider = (ROOT / "terraform/aws/02-ephemeral-eks/versions.tf").read_text(encoding="utf-8")
        self.assertIn('QuantumShieldCluster = var.foundation.name', provider)
        guide = (ROOT / "docs/guides/04-finops-start-stop-playbook.md").read_text(encoding="utf-8")
        self.assertIn("logs:DescribeLogGroups", guide)
        self.assertIn("cluster destroy vẫn được báo hoàn tất nhưng wrapper sẽ in cảnh báo", guide)
        self.assertIn("Value=='owned'", guide)
        self.assertIn("Name=tag-key", guide)
        self.assertIn("QuantumShieldCluster", guide)

    def test_aws_monthly_budget_emails_operator_at_actual_spend_thresholds(self):
        terraform = (ROOT / "terraform/aws/01-persistent/main.tf").read_text(encoding="utf-8")
        match = re.search(
            r'resource\s+"aws_budgets_budget"\s+"account"\s*\{(?P<body>[\s\S]*?)(?=^\})',
            terraform,
            re.MULTILINE,
        )
        self.assertIsNotNone(match, "monthly account budget resource is required")
        body = match.group("body")
        self.assertIn("dynamic \"notification\"", body)
        self.assertIn("for_each = toset([5, 10, var.monthly_budget_usd])", body)
        self.assertEqual(body.count('notification_type          = "ACTUAL"'), 1)
        self.assertEqual(body.count('comparison_operator        = "GREATER_THAN"'), 1)
        self.assertEqual(body.count('threshold_type             = "ABSOLUTE_VALUE"'), 1)
        self.assertIn("threshold                  = notification.value", body)
        self.assertEqual(body.count("subscriber_email_addresses = [var.budget_email]"), 1)

    def test_core_agent_security_protocol_tests_cannot_silently_skip(self):
        tests = ROOT / "src/ai-agent-orchestrator/tests"
        sources = "\n".join(
            path.read_text(encoding="utf-8")
            for name in ("test_runtime_mcp.py", "test_provider_adapters.py", "test_forensics_mcp.py", "test_evidence.py")
            for path in [tests / name]
        )
        self.assertNotIn("importorskip", sources)
        self.assertNotIn("skipif(not MLDSA_AVAILABLE", sources)
        self.assertIn("from cryptography.hazmat.primitives.asymmetric import mldsa", sources)
        self.assertIn("test_missing_mldsa_backend_fails_closed", sources)

    def test_forensics_provenance_is_bound_to_verified_storage_adapter(self):
        runtime = (ROOT / "src/ai-agent-orchestrator/qshield/runtime.py").read_text(encoding="utf-8")
        tests = (ROOT / "src/ai-agent-orchestrator/tests/test_runtime_mcp.py").read_text(encoding="utf-8")
        self.assertIn('"local_mock", "aws_s3_object_lock", "minio_object_lock",', runtime)
        self.assertIn('verified.get("provenance") != provenance', runtime)
        self.assertIn("test_collect_evidence_binds_store_provenance_to_verification", tests)
        self.assertIn("test_collect_evidence_rejects_unbound_store_provenance", tests)

    def test_signing_dependencies_fail_before_mcp_servers_become_ready(self):
        runtime = (ROOT / "src/ai-agent-orchestrator/qshield/runtime.py").read_text(encoding="utf-8")
        approval = (ROOT / "src/ai-agent-orchestrator/qshield/mcp/approval.py").read_text(encoding="utf-8")
        containment = (ROOT / "src/ai-agent-orchestrator/qshield/mcp/containment_server.py").read_text(encoding="utf-8")
        forensics = (ROOT / "src/ai-agent-orchestrator/qshield/mcp/forensics_server.py").read_text(encoding="utf-8")
        tests = (ROOT / "src/ai-agent-orchestrator/tests/test_runtime_mcp.py").read_text(encoding="utf-8")
        self.assertIn("load_approval_key(Path(os.getenv", runtime)
        self.assertIn("if len(key) < 32", approval)
        self.assertIn("load_approval_key(KEY_FILE)", containment)
        serve_at = forensics.index('    serve("forensics-mcp"')
        self.assertLess(forensics.index("    signer()"), serve_at)
        self.assertLess(forensics.index("    trusted_public_keys()"), serve_at)
        self.assertIn("test_workflow_startup_fails_when_approval_key_is_missing_or_short", tests)

    def test_eks_worker_iam_is_limited_to_regional_discovery_and_deployed_images(self):
        node = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
        variables = (ROOT / "terraform/aws/02-ephemeral-eks/variables.tf").read_text(encoding="utf-8")
        foundation = (ROOT / "terraform/aws/01-persistent/outputs.tf").read_text(encoding="utf-8")
        tf_test = (ROOT / "terraform/aws/02-ephemeral-eks/tests/cluster.tftest.hcl").read_text(encoding="utf-8")

        self.assertNotIn("AmazonEKSWorkerNodePolicy", node)
        self.assertNotIn("AmazonEC2ContainerRegistryPullOnly", node)
        self.assertEqual(node.count('"aws:RequestedRegion" = var.foundation.region'), 3)
        self.assertIn('Action   = ["eks:DescribeCluster"]', node)
        self.assertIn("Resource = aws_eks_cluster.demo.arn", node)
        self.assertRegex(node, r'Action\s*=\s*\["ecr:GetAuthorizationToken"\]')
        self.assertIn('"ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"', node)
        self.assertIn("Resource = var.foundation.image_repository_arns", node)
        self.assertIn('arn:aws:ecr:${var.foundation.region}:${var.foundation.eks_addon_registry_account_id}:repository/*', node)
        self.assertIn('Action    = ["ecr:GetAuthorizationToken"]', node)
        self.assertIn('Resource = var.foundation.kyverno_chart_repository_arn', node)
        self.assertRegex(variables, r"kyverno_chart_repository_arn\s*=\s*string")
        self.assertRegex(variables, r"image_repository_arns\s*=\s*list\(string\)")
        self.assertRegex(variables, r"eks_addon_registry_account_id\s*=\s*string")
        self.assertIn('regex("^[0-9]{12}$", var.foundation.eks_addon_registry_account_id)', variables)
        self.assertIn('regex("^vpc-[0-9a-f]{8,17}$", var.foundation.vpc_id)', variables)
        self.assertIn("length(distinct(var.foundation.subnet_ids)) == 2", variables)
        self.assertIn('regex("^arn:aws:kms:${var.foundation.region}:', variables)
        self.assertIn("length(distinct(var.foundation.image_repository_arns)) == 23", variables)
        self.assertIn("|argocd|", variables)
        self.assertIn("kyverno/(background-controller|cleanup-controller|kyverno|kyverno-cli|kyvernopre|readiness-checker|reports-controller)", variables)
        self.assertIn("grafana|", variables)
        self.assertIn("prometheus|", variables)
        self.assertIn("repository/${var.foundation.name}/(ai-agent-orchestrator|argocd|cartservice", variables)
        self.assertIn("image_repository_arns = concat(", foundation)
        self.assertIn("aws_ecr_repository.argocd.arn", foundation)
        persistent_main = (ROOT / "terraform/aws/01-persistent/main.tf").read_text(encoding="utf-8")
        self.assertIn('resource "aws_ecr_repository" "argocd"', persistent_main)
        self.assertIn("aws_ecr_repository.monitoring", foundation)
        self.assertIn("aws_ecr_repository.tunnel", foundation)
        self.assertIn("aws_ecr_repository.kyverno", foundation)
        self.assertIn("kyverno_repository_urls", foundation)
        self.assertIn(
            '"grafana", "prometheus"',
            persistent_main,
        )
        self.assertIn("eks_addon_registry_account_id = var.eks_addon_registry_account_id", foundation)
        self.assertIn("retention_days                = var.retention_days", foundation)
        self.assertIn("retention_days                = number", variables)
        self.assertIn("floor(var.foundation.retention_days) == var.foundation.retention_days", variables)
        addon_registry_variable = (ROOT / "terraform/aws/01-persistent/variables.tf").read_text(encoding="utf-8")
        self.assertIn('variable "eks_addon_registry_account_id"', addon_registry_variable)
        self.assertNotIn('default     = "602401143452"', addon_registry_variable)

    def test_trivy_terraform_exceptions_are_narrow_and_documented(self):
        foundation = (ROOT / "terraform/aws/01-persistent/main.tf").read_text(encoding="utf-8")
        eks = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
        eks_test = (ROOT / "terraform/aws/02-ephemeral-eks/tests/cluster.tftest.hcl").read_text(encoding="utf-8")

        chart_declaration = 'resource "aws_ecr_repository" "kyverno_chart" {'
        chart_prefix, chart_body = foundation.split(chart_declaration, 1)
        chart = chart_prefix[-600:] + chart_declaration + chart_body.split("\n}", 1)[0]
        self.assertIn("trivy:ignore:AVD-AWS-0030:exp:2027-12-31", chart)
        self.assertIn("OCI Helm chart", chart)
        self.assertIn("scan_on_push = false", chart)

        cluster_declaration = 'resource "aws_eks_cluster" "demo" {'
        cluster_prefix, cluster_body = eks.split(cluster_declaration, 1)
        cluster = cluster_prefix[-600:] + cluster_declaration + cluster_body.split("\n}", 1)[0]
        self.assertIn("trivy:ignore:AVD-AWS-0039:exp:2027-12-31", cluster)
        self.assertIn("Kubernetes API data", cluster)
        self.assertRegex(cluster, r'(?m)^\s+version\s*=\s*"1\.35"$')
        self.assertIn('aws_eks_cluster.demo.version == "1.35"', eks_test)

    def test_kyverno_chart_uses_the_publisher_ecr_path_prefix(self):
        app = read_yaml(ROOT / "argocd/apps/kyverno.yaml")
        node = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
        tf_test = (ROOT / "terraform/aws/02-ephemeral-eks/tests/cluster.tftest.hcl").read_text(encoding="utf-8")
        self.assertEqual(app["spec"]["source"]["targetRevision"], "3.10.0")
        self.assertEqual(
            app["spec"]["source"]["helm"]["valuesObject"]["global"]["image"]["registry"],
            "310649434686.dkr.ecr.ap-southeast-2.amazonaws.com/quantumshield",
        )
        self.assertEqual(
            app["spec"]["source"]["repoURL"],
            "310649434686.dkr.ecr.ap-southeast-2.amazonaws.com/quantumshield",
        )
        self.assertEqual(app["spec"]["source"]["chart"], "kyverno")
        self.assertEqual(app["spec"]["source"]["helm"]["valuesObject"]["test"]["image"]["tag"], "v1.20.0")
        self.assertEqual(app["spec"]["source"]["helm"]["valuesObject"]["webhooksCleanup"]["image"]["tag"], "v1.20.0")
        publisher = (ROOT / "scripts/publish-aws-ecr-images.ps1").read_text(encoding="utf-8")
        self.assertIn("$kyvernoChartSha256 = '55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301'", publisher)
        self.assertIn("function Invoke-QsHelm([string[]]$Arguments)", publisher)
        self.assertIn("Set-QsRegistryAuthConfig -Path $helmRegistryConfig -Registry $registry -Password $registryPassword", publisher)
        self.assertIn("'pull', \"oci://$Registry/quantumshield/kyverno\", '--version', $ChartVersion", publisher)
        credential_docs = list(yaml.safe_load_all((ROOT / "argocd/bootstrap/kyverno-ecr-credentials.yaml").read_text(encoding="utf-8")))
        service_account, role, binding, repository_secret, cronjob = credential_docs
        self.assertEqual(repository_secret["stringData"]["url"], app["spec"]["source"]["repoURL"])
        aws_guide = (ROOT / "docs/guides/03-aws-terraform-deploy-guide.md").read_text(encoding="utf-8")
        renderer = (ROOT / "scripts/render-aws-deployment.ps1").read_text(encoding="utf-8")
        self.assertIn("kyverno_chart_repository_url", renderer)
        self.assertIn('$chartRepositoryBase = "$registry/quantumshield"', renderer)
        self.assertIn("Set-QsFileLiteralOrPattern $kyvernoApp 'REPLACE_WITH_ECR_CHART_REPOSITORY' $chartRepositoryBase", renderer)
        self.assertIn("(?<=repoURL: )[0-9]{12}[.]dkr[.]ecr[.][a-z0-9-]+[.]amazonaws[.]com/quantumshield", renderer)
        self.assertIn("render-aws-deployment.ps1", aws_guide)
        self.assertIn("outside the source checkout", aws_guide)
        self.assertNotIn("Replace repository placeholder in", aws_guide)
        self.assertEqual(service_account["metadata"]["name"], "argocd-ecr-credential-refresh")
        self.assertEqual(role["rules"][0]["resourceNames"], ["kyverno-ecr-repository"])
        self.assertEqual(set(role["rules"][0]["verbs"]), {"get", "patch"})
        self.assertEqual(binding["subjects"][0]["name"], service_account["metadata"]["name"])
        self.assertEqual(repository_secret["metadata"]["labels"]["argocd.argoproj.io/secret-type"], "repository")
        self.assertEqual(repository_secret["stringData"]["enableOCI"], "true")
        self.assertEqual(repository_secret["stringData"]["password"], "awaiting-initial-credential-refresh")
        self.assertEqual(cronjob["spec"]["schedule"], "0 */6 * * *")
        pod_spec = cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["serviceAccountName"], service_account["metadata"]["name"])
        container = pod_spec["containers"][0]
        self.assertEqual(container["command"], ["python", "-m", "qshield.ecr_auth"])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])
        auth_module = (ROOT / "src/ai-agent-orchestrator/qshield/ecr_auth.py").read_text(encoding="utf-8")
        self.assertIn('_CHART_REPOSITORY_NAMESPACE = "quantumshield"', auth_module)
        self.assertIn('patch_namespaced_secret(_SECRET_NAME, _NAMESPACE, patch)', auth_module)
        self.assertIn('timedelta(minutes=5)', auth_module)
        for image in (
            "kyverno/background-controller", "kyverno/cleanup-controller", "kyverno/kyverno",
            "kyverno/kyverno-cli", "kyverno/kyvernopre", "kyverno/readiness-checker",
            "kyverno/reports-controller",
        ):
            self.assertIn(image, publisher)
        for name in ("worker", "forensics_endpoint"):
            security_group = node.split(f'resource "aws_security_group" "{name}" {{', 1)[1].split("\nresource ", 1)[0]
            self.assertNotRegex(security_group, r"(?m)^\s*(?:ingress|egress)\s*(?:=|\{)")
        endpoint_output = (ROOT / "terraform/aws/02-ephemeral-eks/outputs.tf").read_text(encoding="utf-8")
        endpoint_renderer = (ROOT / "scripts/render-aws-forensics-egress.ps1").read_text(encoding="utf-8")
        for output_field in (
            "vpc_id     = var.foundation.vpc_id", "subnet_ids = var.foundation.subnet_ids",
            "endpoint_id           = endpoint.id", "service_name          = endpoint.service_name",
            "vpc_id                = endpoint.vpc_id", "subnet_ids            = endpoint.subnet_ids",
        ):
            self.assertIn(output_field, endpoint_output)
        for eni_binding in (
            "InterfaceType -cne 'vpc_endpoint'", "RequesterManaged -ne $true",
            'Description -cne "VPC Endpoint Interface $EndpointId"',
            "Interface.VpcId -cne $VpcId", "Interface.SubnetId -cnotin $SubnetIds",
            "function Assert-QsEndpointInterfaceCoverage", "$Interfaces.Count -ne $ExpectedSubnetIds.Count",
        ):
            self.assertIn(eni_binding, endpoint_renderer)
        self.assertIn("output.forensics_endpoint_interfaces.vpc_id == var.foundation.vpc_id", tf_test)
        self.assertIn("output.forensics_endpoint_interfaces.endpoints.ec2.service_name", tf_test)
        self.assertIn("toset(output.forensics_endpoint_interfaces.endpoints.s3.subnet_ids)", tf_test)
        self.assertIn("worker_ecr_pull", tf_test)
        self.assertIn("Statement[2].Resource ==", tf_test)
        self.assertIn("reject_project_account_as_eks_image_publisher", tf_test)
        self.assertIn("reject_unscoped_worker_image_repository", tf_test)
        self.assertIn("reject_invalid_foundation_network_and_storage_ids", tf_test)
        self.assertIn("reject_cross_region_evidence_key", tf_test)
        self.assertIn("eks_addon_registry_account_id", tf_test)
        self.assertIn('policy_arn = "arn:aws:iam::aws:policy/AmazonEBSCSIDriverEKSClusterScopedPolicy"', node)
        self.assertIn('tags     = each.key == "ebs" ? { "eks-cluster-name" = local.name } : {}', node)
        self.assertIn('aws_iam_role_policy_attachment.ebs.policy_arn == "arn:aws:iam::aws:policy/AmazonEBSCSIDriverEKSClusterScopedPolicy"', tf_test)
        self.assertIn('aws_iam_role.irsa["ebs"].tags["eks-cluster-name"] == local.name', tf_test)
        self.assertIn("var.addon_versions.ebs_csi", (ROOT / "terraform/aws/02-ephemeral-eks/variables.tf").read_text(encoding="utf-8"))
        self.assertIn("Amazon EBS CSI 1.58.0 or newer is required", (ROOT / "terraform/aws/02-ephemeral-eks/variables.tf").read_text(encoding="utf-8"))
        self.assertIn("reject_ebs_csi_without_cluster_scoped_volume_tags", tf_test)
        self.assertIn("private_operator_access_is_security_group_scoped", tf_test)
        self.assertIn("reject_invalid_private_operator_security_group_id", tf_test)
        self.assertIn('regex("^sg-([0-9a-f]{8}|[0-9a-f]{17})$", var.operator_private_sg_id)',
                      (ROOT / "terraform/aws/02-ephemeral-eks/variables.tf").read_text(encoding="utf-8"))
        self.assertIn("rule.cidr_ipv4 == null && rule.cidr_ipv6 == null", tf_test)
        self.assertIn('api.ip_protocol == "tcp"', tf_test)
        self.assertIn('api.from_port == 443 &&', tf_test)
        self.assertIn('toset(keys(aws_vpc_security_group_ingress_rule.control_plane)) == toset(["443", "10250", "9443", "15017"])', tf_test)
        self.assertIn('rule.ip_protocol == "tcp"', tf_test)
        self.assertIn("public_operator_access_is_ipv4_32_scoped", tf_test)
        self.assertIn("toset(aws_eks_cluster.demo.vpc_config[0].public_access_cidrs) == toset(var.operator_public_ipv4)", tf_test)
        self.assertIn("reject_broad_operator_public_cidr", tf_test)
        self.assertIn("reject_private_operator_public_ip", tf_test)
        self.assertIn("reject_loopback_operator_public_ip", tf_test)
        self.assertIn("reject_documentation_operator_public_ip", tf_test)
        operator_ipv4 = (ROOT / "terraform/aws/02-ephemeral-eks/variables.tf").read_text(encoding="utf-8")
        operator_validation = operator_ipv4.split('variable "operator_public_ipv4" {', 1)[1].split("\nvariable ", 1)[0]
        for network in ("10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "198.51.100.0/24", "203.0.113.0/24"):
            self.assertIn(f'"{network}"', operator_validation)
        self.assertIn("globally routable IPv4 /32", operator_validation)
        self.assertIn('operator_private_sg_id = "sg-00000000000000001"', tf_test)

    def test_aws_terraform_guide_creates_both_root_variable_files_safely(self):
        guide = (ROOT / "docs/guides/03-aws-terraform-deploy-guide.md").read_text(encoding="utf-8")
        ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        persistent_tf = (ROOT / "terraform/aws/01-persistent/main.tf").read_text(encoding="utf-8")
        persistent_test = (ROOT / "terraform/aws/01-persistent/tests/foundation.tftest.hcl").read_text(encoding="utf-8")
        eks_tf = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
        persistent_readme = (ROOT / "terraform/aws/01-persistent/README.md").read_text(encoding="utf-8")
        self.assertIn("terraform/aws/01-persistent/terraform.tfvars", guide)
        for required in (
            "bucket_name", "retention_days", "availability_zones", "github_repository",
            "github_owner_id", "github_repository_id",
            "monthly_budget_usd", "budget_email",
        ):
            self.assertIn(required, guide)
        self.assertIn("terraform/aws/02-ephemeral-eks/terraform.tfvars.json", guide)
        self.assertIn("output -json foundation", guide)
        self.assertIn("Refusing to overwrite $eksVarsPath", guide)
        self.assertIn("general_https_egress_cidrs = @()", guide)
        self.assertIn("cloudflare_tunnel_egress_enabled = $false", guide)
        self.assertIn("-var-file=terraform.tfvars.json aws_cloudwatch_log_group.control_plane", guide)
        self.assertIn("state rm aws_cloudwatch_log_group.control_plane", guide)
        for variable in (
            "QS_AWS_GITHUB_REPOSITORY", "QS_AWS_GITHUB_BRANCH", "QS_AWS_INSPECT_ROLE_ARN",
            "QS_AWS_REGION", "QS_AWS_ACCOUNT_ID", "QS_EVIDENCE_BUCKET",
            "QS_EVIDENCE_KMS_KEY_ARN", "QS_EVIDENCE_RETENTION_DAYS",
        ):
            self.assertIn(variable, guide)
        self.assertNotIn('aws_cloudwatch_log_group.control_plane', persistent_tf + persistent_test)
        self.assertIn('resource "aws_cloudwatch_log_group" "control_plane"', eks_tf)
        self.assertIn("control-plane log group belong to the sibling EKS root", persistent_readme)
        self.assertIn("*.tfvars.json", ignore)

    def test_aws_foundation_audit_is_manual_oidc_and_read_only(self):
        workflow = read_yaml(WORKFLOWS / "quantumshield-aws-foundation-audit.yaml")
        terraform_test = (ROOT / "terraform/aws/01-persistent/tests/foundation.tftest.hcl").read_text(encoding="utf-8")
        terraform = (ROOT / "terraform/aws/01-persistent/main.tf").read_text(encoding="utf-8")
        self.assertEqual(set(workflow["on"]), {"workflow_dispatch"})
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        job = workflow["jobs"]["inspect-evidence-bucket"]
        self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write"})
        self.assertIn("github.repository == vars.QS_AWS_GITHUB_REPOSITORY", job["if"])
        self.assertIn("vars.QS_AWS_GITHUB_BRANCH", job["if"])
        credential_action = next(step for step in job["steps"] if step.get("uses", "").startswith("aws-actions/"))
        self.assertEqual(
            credential_action["uses"],
            "aws-actions/configure-aws-credentials@dc15517bef6b1d2dbba9c6871a971c61ecfbc08e",
        )
        self.assertEqual(credential_action["with"]["role-duration-seconds"], "900")
        self.assertEqual(credential_action["with"]["allowed-account-ids"], "${{ vars.QS_AWS_ACCOUNT_ID }}")
        self.assertIn('"token.actions.githubusercontent.com:sub" = "repo:${split("/", var.github_repository)[0]}@${var.github_owner_id}/${split("/", var.github_repository)[1]}@${var.github_repository_id}:ref:refs/heads/${var.github_branch}"', terraform)
        audit_script = "\n".join(step.get("run", "") for step in job["steps"])
        for required in (
            "get-bucket-versioning", "get-object-lock-configuration", "get-bucket-encryption",
            "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration",
            "github_owner_id", "github_repository_id",
        ):
            self.assertIn(required, audit_script + terraform_test)
        for forbidden in ("pull_request", "s3:PutObject", "terraform apply", "kubectl apply", "docker push"):
            self.assertNotIn(forbidden, json.dumps(workflow))

    def test_aws_renderer_validates_report_and_isolates_generated_gitops_tree(self):
        renderer = (ROOT / "scripts/render-aws-deployment.ps1").read_text(encoding="utf-8")
        aws_guide = (ROOT / "docs/guides/03-aws-terraform-deploy-guide.md").read_text(encoding="utf-8")
        self.assertIn("$expectedImages = @(", renderer)
        self.assertIn("exact 23 expected ECR image references", renderer)
        for image in (
            "ai-agent-orchestrator", "argocd", "cartservice", "checkoutservice", "cloudflared",
            "currencyservice", "emailservice", "frontend", "grafana", "paymentservice", "pqc-nginx",
            "productcatalogservice", "prometheus", "recommendationservice", "redis",
            "shippingservice", "kyverno/background-controller", "kyverno/cleanup-controller",
            "kyverno/kyverno", "kyverno/kyverno-cli", "kyverno/kyvernopre",
            "kyverno/readiness-checker", "kyverno/reports-controller",
        ):
            self.assertIn(f"'{image}'", renderer)
        self.assertIn("completed scan summary for every image", renderer)
        self.assertIn("function Get-QsAwsJson", renderer)
        self.assertIn("'sts', 'get-caller-identity'", renderer)
        self.assertIn("'ecr', 'describe-images'", renderer)
        self.assertIn("'ecr', 'describe-image-scan-findings'", renderer)
        self.assertIn("$tagResult.imageDetails[0].imageDigest -cne $image.Digest", renderer)
        self.assertIn("function Get-QsSeverityCount", renderer)
        self.assertIn("if (!$property) { return [long]0 }", renderer)
        self.assertIn("output -json", renderer)
        self.assertIn("kyverno_chart_repository_url", renderer)
        self.assertIn("Set-QsImageDigest", renderer)
        self.assertIn("Where-Object { $_.Extension -in @('.yaml', '.yml') }", renderer)
        self.assertIn("Rendered deployment output must be outside the source repository.", renderer)
        self.assertIn("Refusing to overwrite rendered deployment output", renderer)
        self.assertIn("[IO.Directory]::Move($stagePath, $outputFullPath)", renderer)
        self.assertRegex(
            renderer,
            r"(?s)\[IO\.Directory\]::Move\(\$stagePath, \$outputFullPath\).*?finally\s*\{"
            r"\s*if \(Test-Path -LiteralPath \$stagePath\)\s*\{\s*"
            r"Remove-Item -LiteralPath \$stagePath -Recurse -Force -ErrorAction Stop\s*\}\s*\}",
        )
        self.assertIn("REPLACE_WITH_", renderer)
        self.assertIn("owner-controlled GitOps repository", aws_guide)
        self.assertIn("ecr:DescribeImageScanFindings", aws_guide)
        self.assertIn("sts:GetCallerIdentity", aws_guide)

    def test_persistent_evidence_bucket_requires_tls_and_exact_kms_headers(self):
        foundation = (ROOT / "terraform/aws/01-persistent/main.tf").read_text(encoding="utf-8")
        tf_test = (ROOT / "terraform/aws/01-persistent/tests/foundation.tftest.hcl").read_text(encoding="utf-8")

        policy = foundation.split('resource "aws_s3_bucket_policy" "evidence" {', 1)[1].split("\nresource ", 1)[0]
        self.assertIn('Sid       = "RequireTLS"', policy)
        self.assertIn('Effect = "Deny", Principal = "*", Action = "s3:*"', policy)
        self.assertIn('"aws:SecureTransport" = "false"', policy)
        self.assertIn('Sid       = "RequireKMSEncryption"', policy)
        self.assertIn('Effect = "Deny", Principal = "*", Action = "s3:PutObject"', policy)
        self.assertIn('Resource  = "${aws_s3_bucket.evidence.arn}/*"', policy)
        self.assertIn('"s3:x-amz-server-side-encryption" = "aws:kms"', policy)
        self.assertIn('Sid       = "RequireEvidenceKey"', policy)
        self.assertIn('"s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.evidence.arn', policy)
        self.assertIn('Statement[0].Sid == "RequireTLS"', tf_test)
        self.assertIn('Statement[0].Effect == "Deny"', tf_test)
        self.assertIn('Statement[0].Action == "s3:*"', tf_test)
        self.assertIn('Statement[1].Sid == "RequireKMSEncryption"', tf_test)
        self.assertIn('Statement[1].Effect == "Deny"', tf_test)
        self.assertIn('Statement[1].Action == "s3:PutObject"', tf_test)
        self.assertIn('Statement[2].Sid == "RequireEvidenceKey"', tf_test)
        self.assertIn('Statement[2].Effect == "Deny"', tf_test)
        self.assertIn('Statement[2].Action == "s3:PutObject"', tf_test)

    def test_persistent_bucket_name_rejects_aws_invalid_and_reserved_names(self):
        variables = (ROOT / "terraform/aws/01-persistent/variables.tf").read_text(encoding="utf-8")
        tf_test = (ROOT / "terraform/aws/01-persistent/tests/foundation.tftest.hcl").read_text(encoding="utf-8")
        validation = variables.split('variable "bucket_name" {', 1)[1].split("\nvariable ", 1)[0]

        for rule in (
            "length(var.bucket_name) >= 3 && length(var.bucket_name) <= 63",
            'regex("^[a-z0-9][a-z0-9.-]*[a-z0-9]$", var.bucket_name)',
            'strcontains(var.bucket_name, "..")',
            'cidrnetmask("${var.bucket_name}/32")',
            'startswith(var.bucket_name, "xn--")',
            'startswith(var.bucket_name, "sthree-")',
            'startswith(var.bucket_name, "amzn-s3-demo-")',
            'endswith(var.bucket_name, "-s3alias")',
            'endswith(var.bucket_name, "--ol-s3")',
            'endswith(var.bucket_name, ".mrap")',
            'endswith(var.bucket_name, "--x-s3")',
            'endswith(var.bucket_name, "--table-s3")',
            'endswith(var.bucket_name, "-an")',
        ):
            self.assertIn(rule, validation)
        for case in (
            "reject_s3_bucket_name_shorter_than_three_characters",
            "reject_s3_bucket_name_longer_than_sixty_three_characters",
            "reject_uppercase_or_unsupported_s3_bucket_characters",
            "reject_s3_bucket_name_with_adjacent_periods",
            "reject_ip_address_s3_bucket_name",
            "reject_reserved_s3_bucket_prefixes",
            "reject_s3_website_reserved_bucket_prefix",
            "reject_s3_demo_reserved_bucket_prefix",
            "reject_s3_bucket_names_with_invalid_boundaries",
            "reject_s3_access_point_alias_suffix",
            "reject_s3_object_lambda_alias_suffix",
            "reject_s3_multi_region_access_point_suffix",
            "reject_s3_directory_bucket_suffix",
            "reject_s3_table_bucket_suffix",
            "reject_account_regional_suffix_for_global_bucket_resource",
        ):
            self.assertIn(case, tf_test)

    def test_eks_irsa_trust_is_exactly_bound_to_service_accounts(self):
        node = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
        tf_test = (ROOT / "terraform/aws/02-ephemeral-eks/tests/cluster.tftest.hcl").read_text(encoding="utf-8")

        trust = node.split('resource "aws_iam_role" "irsa" {', 1)[1].split("\nresource ", 1)[0]
        self.assertIn('"system:serviceaccount:kube-system:aws-node"', node)
        self.assertIn('"system:serviceaccount:kube-system:ebs-csi-controller-sa"', node)
        self.assertIn('"system:serviceaccount:security-ops:forensics-mcp"', node)
        self.assertIn('"system:serviceaccount:argocd:argocd-ecr-credential-refresh"', node)
        self.assertIn('"${local.issuer}:sub" = each.value', trust)
        self.assertIn('"${local.issuer}:aud" = "sts.amazonaws.com"', trust)
        self.assertIn('toset(keys(local.irsa_users)) == toset(["argocd_ecr", "cni", "ebs", "forensics"])', tf_test)
        self.assertIn('Condition.StringEquals["${local.issuer}:sub"] == subject', tf_test)
        self.assertIn('Condition.StringEquals["${local.issuer}:aud"] == "sts.amazonaws.com"', tf_test)
        self.assertIn("aws_eks_access_entry.operator.principal_arn == var.operator_role_arn", tf_test)
        self.assertIn('AmazonEKSClusterAdminPolicy" &&', tf_test)
        self.assertIn('access_scope[0].type == "cluster"', tf_test)

    def test_eks_worker_https_egress_is_default_deny_and_cidr_scoped(self):
        node = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
        variables = (ROOT / "terraform/aws/02-ephemeral-eks/variables.tf").read_text(encoding="utf-8")
        tf_test = (ROOT / "terraform/aws/02-ephemeral-eks/tests/cluster.tftest.hcl").read_text(encoding="utf-8")

        rule = node.split('resource "aws_vpc_security_group_egress_rule" "https" {', 1)[1].split("\n}", 1)[0]
        self.assertIn("for_each          = var.general_https_egress_cidrs", rule)
        self.assertIn("cidr_ipv4         = each.key", rule)
        self.assertNotIn('cidr_ipv4         = "0.0.0.0/0"', rule)
        self.assertIn('variable "general_https_egress_cidrs"', variables)
        self.assertIn("default     = []", variables)
        self.assertIn('tonumber(split("/", cidr)[1]) >= 24', variables)
        self.assertIn("cidrsubnet(cidr, 0, 0) == cidr", variables)
        self.assertIn('"10.0.0.0/8"', variables)
        self.assertIn('"100.64.0.0/10"', variables)
        self.assertIn('"198.51.100.0/24"', variables)
        api_rule = node.split('resource "aws_vpc_security_group_egress_rule" "cluster_api" {', 1)[1].split("\n}", 1)[0]
        self.assertIn("referenced_security_group_id = aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id", api_rule)
        self.assertIn('ip_protocol                  = "tcp"', api_rule)
        self.assertIn("from_port                    = 443", api_rule)
        self.assertIn("to_port                      = 443", api_rule)
        self.assertIn("aws_vpc_security_group_egress_rule.cluster_api", node)
        node_group = node.split('resource "aws_eks_node_group" "spot" {', 1)[1].split("\nresource ", 1)[0]
        self.assertIn("aws_vpc_security_group_egress_rule.cluster_api", node_group)
        self.assertIn("explicit_general_https_egress_allowlist", tf_test)
        self.assertIn("reject_world_worker_https_egress", tf_test)
        self.assertIn("reject_broad_worker_https_egress", tf_test)
        self.assertIn("reject_noncanonical_worker_https_egress", tf_test)
        self.assertIn("reject_private_worker_https_egress", tf_test)
        self.assertIn("reject_shared_worker_https_egress", tf_test)
        self.assertIn("reject_documentation_worker_https_egress", tf_test)

    def test_scoped_canary(self):
        fixture = json.loads((SECURITY / "falco/alert.synthetic.json").read_text())
        rules = read_yaml(SECURITY / "falco/rules.yaml")
        self.assertEqual(fixture["source"], "synthetic_replay")
        self.assertIn(fixture["rule"], {rule.get("rule") for rule in rules})
        syscall_rules = [rule for rule in rules if "rule" in rule]
        self.assertTrue(all(rule["source"] == "syscall" for rule in syscall_rules))
        for rule in syscall_rules:
            self.assertEqual(set(fixture["output_fields"]), {"k8s.ns.name", "k8s.pod.name", "k8s.pod.uid"})
            self.assertNotRegex(rule["output"], r"%(proc|user|fd|evt)\.")
        canary_rules = [rule for rule in syscall_rules if rule["condition"].startswith("quantumshield_canary and ")]
        self.assertTrue(canary_rules)
        for rule in canary_rules:
            self.assertTrue(rule["condition"].startswith("quantumshield_canary and "))
        payment_rules = [rule for rule in syscall_rules
                         if rule["condition"].startswith("quantumshield_paymentservice and ")]
        self.assertEqual(len(payment_rules), 3)
        payment_rule = next(rule for rule in payment_rules
                            if rule["rule"] == "QuantumShield payment honey-secret opened")
        payment_macro = next(rule for rule in rules if rule.get("macro") == "quantumshield_paymentservice")
        self.assertIn("k8s.pod.label[app] = paymentservice", payment_macro["condition"])
        self.assertIn("fd.name = /usr/src/app/.env.backup", payment_rule["condition"])
        self.assertIn("honey-secret", payment_rule["tags"])
        demo = (ROOT / "scripts/demo-attack.ps1").read_text(encoding="utf-8")
        self.assertIn("cat /usr/src/app/.env.backup >/dev/null", demo)
        self.assertIn("event.rule -ceq 'QuantumShield payment honey-secret opened'", demo)
        self.assertIn("event.provenance -ceq 'falco'", demo)
        self.assertIn("$ReadHoneySecret -and $Context -cne 'kind-quantumshield'", demo)
        config, pod = yaml.safe_load_all((SECURITY / "falco/canary.yaml").read_text())
        self.assertEqual(config["kind"], "ConfigMap")
        self.assertEqual(config["metadata"]["name"], pod["spec"]["volumes"][0]["configMap"]["name"])
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])

    def test_falco_selects_modern_ebpf_and_has_four_bounded_detection_rules(self):
        values = read_yaml(SECURITY / "falco/falco-values.yaml")
        rules = read_yaml(SECURITY / "falco/rules.yaml")
        syscall_rules = [rule for rule in rules if "rule" in rule]
        self.assertEqual(values["driver"]["kind"], "modern_ebpf")
        self.assertEqual(len(syscall_rules), 4)
        by_name = {rule["rule"]: rule for rule in syscall_rules}
        self.assertEqual(set(by_name), {
            "QuantumShield synthetic marker opened",
            "QuantumShield payment honey-secret opened",
            "QuantumShield payment credential read or suspicious process",
            "QuantumShield payment uncommon outbound connection",
        })
        credentials = by_name["QuantumShield payment credential read or suspicious process"]
        self.assertIn("fd.name in", credentials["condition"])
        self.assertIn("/var/run/secrets/kubernetes.io/serviceaccount/token", credentials["condition"])
        self.assertIn("proc.name in", credentials["condition"])
        egress = by_name["QuantumShield payment uncommon outbound connection"]
        for allowed_port in (53, 80, 443, 50051, 50052, 50053):
            self.assertIn(f"fd.rport != {allowed_port}", egress["condition"])
        self.assertNotIn("not in", egress["condition"])
        for rule in syscall_rules:
            self.assertNotIn("evt.dir", rule["condition"])
            self.assertEqual(rule["priority"], "WARNING")
            self.assertNotRegex(rule["output"], r"%(proc|user|fd|evt)\.")

    def test_falco_rules_are_parsed_by_the_pinned_offline_engine(self):
        workflow = read_yaml(WORKFLOWS / "quantumshield-ci.yaml")
        falco_image = workflow["jobs"]["verify"]["env"]["FALCO"]
        values = read_yaml(SECURITY / "falco/falco-values.yaml")
        self.assertEqual(falco_image.split("@", 1)[1], "sha256:" + values["image"]["tag"].split("@sha256:", 1)[1])
        lint = next(step for step in workflow["jobs"]["verify"]["steps"] if step.get("id") == "lint")
        for required in (
            "docker run --rm --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges",
            '--mount "type=bind,source=$PWD/kustomize/security/falco/rules.yaml,target=/tmp/quantumshield-rules.yaml,readonly"',
            '"$FALCO" /usr/bin/falco --validate /tmp/quantumshield-rules.yaml',
        ):
            self.assertIn(required, lint["run"])

    def test_kyverno_cel_policies_preserve_admission_boundaries(self):
        policy_dir = SECURITY / "kyverno"
        kustomization = read_yaml(policy_dir / "kustomization.yaml")
        policy_files = set(kustomization["resources"])
        policies = {
            read_yaml(policy_dir / name)["metadata"]["name"]: read_yaml(policy_dir / name)
            for name in policy_files
        }
        self.assertEqual(len(policies), len(policy_files))
        self.assertTrue(all(policy["apiVersion"] == "policies.kyverno.io/v1" and
                            policy["kind"] == "ValidatingPolicy" for policy in policies.values()))
        self.assertEqual(set(policies), {
            "require-nonroot", "require-image-digest", "require-networkpolicy",
            "protect-network-state", "protect-quarantined-pod-deletion",
            "protect-network-policies", "require-active-service-selector",
        })
        deletion_policy = policies["protect-quarantined-pod-deletion"]["spec"]
        delete_rules = deletion_policy["matchConstraints"]["resourceRules"]
        self.assertTrue(any("DELETE" in rule["operations"] and "pods" in rule["resources"]
                            for rule in delete_rules))
        self.assertEqual(deletion_policy["validationActions"], ["Deny"])
        self.assertIn("oldObject", str(deletion_policy["validations"]))
        self.assertIn("quarantined", str(deletion_policy["validations"]))
        networkpolicy_validation = str(
            policies["require-networkpolicy"]["spec"]["validations"]
        )
        self.assertIn(
            "dyn(resource.List('networking.k8s.io/v1', 'networkpolicies', 'boutique').items)",
            networkpolicy_validation,
        )
        self.assertIn("'default-deny'", networkpolicy_validation)
        self.assertEqual(policies["protect-network-state"]["spec"]["failurePolicy"], "Fail")
        self.assertIn("containment-mcp", str(policies["protect-network-state"]["spec"]["validations"]))
        containment_policy = str(policies["protect-network-state"]["spec"]["validations"])
        for invariant in (
            "variables.oldLabels[?'app'].orValue('') == 'paymentservice'",
            "variables.oldState == 'active' && variables.state == 'quarantined'",
            "variables.oldState == 'quarantined' && variables.state == 'active'",
            "object.spec == oldObject.spec",
            "object.metadata.?annotations.orValue({}) == oldObject.metadata.?annotations.orValue({})",
            "object.metadata.?finalizers.orValue([]) == oldObject.metadata.?finalizers.orValue([])",
            "object.metadata.?ownerReferences.orValue([]) == oldObject.metadata.?ownerReferences.orValue([])",
            "variables.labels.all(k, k == 'quantumshield.io/network-state'",
            "variables.oldLabels.all(k, k == 'quantumshield.io/network-state'",
        ):
            self.assertIn(invariant, containment_policy)
        self.assertIn("argocd-application-controller",
                      str(policies["protect-network-policies"]["spec"]["validations"]))
        self.assertIn("quantumshield.io/network-state",
                      str(policies["protect-network-policies"]["spec"]["validations"]))
        release_policy = read_yaml(ROOT / "security/release/verify-first-party.yaml.example")
        self.assertEqual(release_policy["kind"], "ImageValidatingPolicy")
        self.assertFalse(any("release" in path for path in policy_files))
        tests = read_yaml(policy_dir / "tests/kyverno-test.yaml")
        self.assertTrue(all(result.get("isValidatingPolicy") == "true" for result in tests["results"]))
        self.assertEqual(tests["context"], "context.yaml")
        self.assertEqual(tests["userinfo"], "user-info.yaml")
        denied_author = read_yaml(policy_dir / "tests/unauthorized-network-policy/kyverno-test.yaml")
        denied_result, = denied_author["results"]
        self.assertEqual(denied_result["result"], "fail")
        self.assertEqual(denied_author["userinfo"], "user-info.yaml")

    def test_readiness_metrics_are_allowlisted_without_dropping_incident_result(self):
        config = next(
            document for document in read_yaml_documents(SECURITY / "monitoring/namespace.yaml")
            if document.get("kind") == "ConfigMap"
        )
        prometheus = yaml.safe_load(config["data"]["prometheus.yml"])
        relabelings = prometheus["scrape_configs"][0]["metric_relabel_configs"]
        metric_filter = next(rule for rule in relabelings if rule.get("action") == "keep")
        labels = next(rule for rule in relabelings if rule.get("action") == "labelkeep")
        for name in ("quantumshield_cbom_available", "quantumshield_readiness_score",
                     "quantumshield_readiness_coverage", "quantumshield_readiness_runtime_coverage"):
            self.assertRegex(name, metric_filter["regex"])
        self.assertRegex("result", labels["regex"])

    def test_pqc_deployment_probe_connects_to_the_bound_ipv4_forward(self):
        deployment_probe = (ROOT / "scripts/probe-pqc-deployment.ps1").read_text(encoding="utf-8")
        handshake_probe = (ROOT / "scripts/probe-pqc-handshake.ps1").read_text(encoding="utf-8")
        self.assertIn("-Server 127.0.0.1 -Port $localPort", deployment_probe)
        self.assertIn('"(?m)^Forwarding from 127\\.0\\.0\\.1:$localPort -> 8443\\r?$"', deployment_probe)
        self.assertIn("$portForward.HasExited -or $forwardOutput -cnotmatch $expectedForward", deployment_probe)
        self.assertIn("'-servername', 'localhost'", handshake_probe)
        self.assertIn("'-verify_hostname', 'localhost'", handshake_probe)

    def test_ai_agent_tracing_is_local_and_payload_free(self):
        service = ROOT / "src/ai-agent-orchestrator"
        dependencies = (service / "pyproject.toml").read_text(encoding="utf-8")
        telemetry = (service / "qshield/telemetry.py").read_text(encoding="utf-8")
        api = (service / "qshield/api.py").read_text(encoding="utf-8")
        runtime = (service / "qshield/runtime.py").read_text(encoding="utf-8")
        aws_overlay = (ROOT / "kustomize/overlays/aws/kustomization.yaml").read_text(encoding="utf-8")
        transport = (service / "qshield/mcp/transport.py").read_text(encoding="utf-8")
        deployment = next(
            document for document in read_yaml_documents(ROOT / "kustomize/overlays/security-ops/security-ops.yaml")
            if document.get("kind") == "Deployment"
        )
        collector = read_yaml(ROOT / "kustomize/overlays/security-ops/otel-collector-config.yaml")
        containers = deployment["spec"]["template"]["spec"]["containers"]
        orchestrator, = [container for container in containers if container["name"] == "server"]
        sidecar, = [container for container in containers if container["name"] == "otel-collector"]

        self.assertIn('"opentelemetry-exporter-otlp-proto-grpc==1.46.1"', dependencies)
        self.assertIn('"opentelemetry-sdk==1.46.1"', dependencies)
        self.assertIn('span.set_attribute("http.route", route.path)', telemetry)
        self.assertNotIn("request.url", telemetry)
        self.assertIn('{"/healthz", "/readyz", "/metrics"}', telemetry)
        self.assertEqual(
            orchestrator["command"],
            ["/usr/local/bin/python3.14", "-m", "qshield.serve_api"],
        )
        self.assertIn("access_log=False", transport)
        self.assertEqual(orchestrator["readinessProbe"]["httpGet"]["path"], "/readyz")
        self.assertIn("record_exception=False", telemetry)
        self.assertIn("set_status_on_exception=False", telemetry)
        self.assertIn("record_exception=False", runtime)
        self.assertIn("set_status_on_exception=False", runtime)
        self.assertNotIn('span.set_attribute("mcp.arguments"', runtime)
        self.assertNotIn('span.set_attribute("mcp.result"', runtime)
        self.assertIn('span.set_attribute("mcp.server", service)', runtime)
        self.assertIn('span.set_attribute("mcp.tool", name)', runtime)
        self.assertIn("provider.force_flush(timeout_millis=2_000)", api)
        self.assertEqual(
            next(env["value"] for env in orchestrator["env"]
                 if env.get("name") == "OTEL_EXPORTER_OTLP_ENDPOINT"),
            "http://127.0.0.1:4317",
        )
        self.assertEqual(
            sidecar["image"],
            "otel/opentelemetry-collector-contrib:0.160.0@sha256:"
            "799dc6cf12c96192af37b5bdba804da8c10b3bc563b43cb90c3f3c58d9572ad6",
        )
        self.assertIn("verbosity: basic", collector["data"]["config.yaml"])
        self.assertIn("exporters: [debug]", collector["data"]["config.yaml"])
        self.assertEqual(aws_overlay.count("$patch: delete"), 6)
        self.assertIn("OTEL_EXPORTER_OTLP_ENDPOINT", aws_overlay)

    def test_mcp_http_transport_requires_per_service_bearer_auth(self):
        service = ROOT / "src/ai-agent-orchestrator"
        transport = (service / "qshield/mcp/transport.py").read_text(encoding="utf-8")
        runtime = (service / "qshield/runtime.py").read_text(encoding="utf-8")
        lock = tomllib.loads((service / "uv.lock").read_text(encoding="utf-8"))
        dependencies = next(package["dependencies"] for package in lock["package"]
                            if package.get("name") == "quantumshield-ai-agent-orchestrator")
        self.assertIn({"name": "httpx2"}, dependencies)
        self.assertIn('scope.get("path") == "/healthz" and scope.get("method") == "GET"', transport)
        self.assertIn("hmac.compare_digest", transport)
        self.assertIn("max_request_body_size=64 * 1024", transport)
        self.assertIn("Authorization", runtime)
        self.assertIn("http_client=http_client", runtime)
        self.assertIn("def load_mcp_tokens(", runtime)
        self.assertIn("MCP bearer tokens must be unique per service", runtime)
        self.assertLess(runtime.index("approval_key = load_approval_key(Path("),
                        runtime.index("self._mcp_tokens = load_mcp_tokens(approval_key=approval_key)"))
        containment = (service / "qshield/mcp/containment_server.py").read_text(encoding="utf-8")
        forensics = (service / "qshield/mcp/forensics_server.py").read_text(encoding="utf-8")
        self.assertIn('require_credential_distinct_from_key(load_mcp_token(), key, "MCP bearer token")', containment)
        self.assertIn('require_credential_distinct_from_key(load_mcp_token(), seed, "MCP bearer token")', forensics)
        self.assertIn("require_credential_distinct_from_key(credential, approval_key, name)", runtime)
        self.assertIn("test_mcp_route_rejects_missing_invalid_or_duplicate_bearer",
                      (service / "tests/test_mcp_transport.py").read_text(encoding="utf-8"))
        self.assertIn("test_mcp_health_bypass_is_get_only",
                      (service / "tests/test_mcp_transport.py").read_text(encoding="utf-8"))
        self.assertIn("test_mcp_tokens_must_be_complete_valid_and_distinct",
                      (service / "tests/test_runtime_mcp.py").read_text(encoding="utf-8"))
        mcp_spec = (ROOT / "docs/specs/05-ai-agent-mcp-and-dfir-spec.md").read_text(encoding="utf-8")
        self.assertIn("startup fail-closed", mcp_spec)
        self.assertIn("qshield-mcp-auth", mcp_spec)

    def test_evidence_binds_image_and_inventory(self):
        service = ROOT / "src/ai-agent-orchestrator"
        workflow = (WORKFLOWS / "quantumshield-ci.yaml").read_text(encoding="utf-8")
        sbom = b'{"bomFormat":"CycloneDX","components":[{"name":"cryptography","version":"50.0.2"}]}'
        cbom, statement_bytes = build_evidence(
            "a" * 64, sbom, service, "example/quantumshield", "b" * 40
        )
        inventory = json.loads(cbom)
        statement = json.loads(statement_bytes)
        self.assertEqual(inventory["entries"][0]["version"], "50.0.2")
        self.assertEqual(inventory["verified_score"], 0)
        self.assertEqual(inventory["coverage"], 100)
        self.assertEqual(inventory["runtime_coverage"], 0)
        self.assertEqual(set(statement), {"_type", "subject", "predicateType", "predicate"})
        self.assertEqual(statement["predicateType"], "urn:quantumshield:pr-inventory:v2")
        self.assertEqual(len(statement["subject"]), 1)
        self.assertEqual(set(statement["subject"][0]), {"name", "digest"})
        self.assertEqual(statement["subject"][0]["name"], "quantumshield-ai-agent-orchestrator")
        self.assertEqual(set(statement["subject"][0]["digest"]), {"sha256"})
        self.assertEqual(statement["subject"][0]["digest"], {"sha256": "a" * 64})
        self.assertEqual(set(statement["predicate"]), {"signer_scope", "source", "sha256"})
        self.assertEqual(statement["predicate"]["signer_scope"], "disposable PR key; untrusted for releases")
        self.assertEqual(statement["predicate"]["source"], {
            "repository": "example/quantumshield", "revision": "b" * 40,
        })
        self.assertIn('source:{repository:$repository,revision:$revision}', workflow)
        self.assertIn('schema:"quantumshield.go-image-inventory.v2"', workflow)
        self.assertIn('--arg revision "$GITHUB_SHA"', workflow)
        system_cbom = build_system_cbom("a" * 64, ROOT, cbom)
        self.assertEqual(set(statement["predicate"]["sha256"]), {
            "sbom.cdx.json", "cbom.json", "system-cbom.json",
        })
        for name, payload in (("sbom.cdx.json", sbom), ("cbom.json", cbom),
                              ("system-cbom.json", system_cbom)):
            self.assertEqual(statement["predicate"]["sha256"][name], hashlib.sha256(payload).hexdigest())
        with self.assertRaises(ValueError):
            build_evidence("not-a-digest", sbom, service, "example/quantumshield", "b" * 40)
        for repository, revision in (
            ("", "b" * 40),
            ("example/quantumshield", "b" * 39),
            ("example/quantumshield", "B" * 40),
        ):
            with self.subTest(repository=repository, revision=revision), self.assertRaises(ValueError):
                build_evidence("a" * 64, sbom, service, repository, revision)

    def test_local_system_cbom_stays_informational_without_runtime_credit(self):
        from security.image_evidence import build_local_system_cbom

        image_digest = "a" * 64
        sbom = b'{"bomFormat":"CycloneDX","components":[{"name":"cryptography","version":"50.0.2"}]}'
        cbom = json.loads(build_local_system_cbom(image_digest, sbom, ROOT))

        self.assertEqual(cbom["image_sha256"], image_digest)
        self.assertEqual(cbom["scope"], "quantumshield-system")
        self.assertEqual(cbom["verified_score"], 0.0)
        self.assertEqual(cbom["coverage"], 70.0)
        self.assertEqual(cbom["runtime_coverage"], 0.0)
        self.assertTrue(all(entry["verified"] == 0 for entry in cbom["entries"]))

    def test_system_cbom_uses_fixed_80_20_weights_and_zero_runtime_credit(self):
        signer_cbom = json.dumps({
            "image_sha256": "a" * 64,
            "scope": "orchestrator forensic signer",
            "entries": [{
                "component": "cryptography", "version": "50.0.2", "primitive": "ML-DSA-65",
                "hop": "forensic manifest", "source": "qshield/evidence.py",
                "status": "source_reference", "confidence": "static", "weight": 0.5, "verified": 0,
            }, {
                "component": "quantumshield-ai-agent-orchestrator", "version": "0.1.0",
                "primitive": "SHA-256", "hop": "forensic manifest", "source": "qshield/evidence.py",
                "status": "source_reference", "confidence": "static", "weight": 0.5, "verified": 0,
            }], "verified_score": 0, "coverage": 100, "runtime_coverage": 0,
        }).encode()

        inventory = json.loads(build_system_cbom("a" * 64, ROOT, signer_cbom))
        weights = {entry["hop"]: entry["weight"] for entry in inventory["entries"]}

        self.assertEqual(inventory["scope"], "quantumshield-system")
        self.assertAlmostEqual(sum(weights.values()), 1.0)
        self.assertAlmostEqual(sum(weight for hop, weight in weights.items()
                                   if hop in {"Cloudflare tunnel", "NGINX origin TLS", "Istio Ambient HBONE"}), 0.8)
        self.assertAlmostEqual(sum(weight for hop, weight in weights.items()
                                   if hop.startswith("Go service:") or hop == "forensic manifest"), 0.2)
        self.assertEqual(inventory["verified_score"], 0)
        self.assertEqual(inventory["runtime_coverage"], 0)
        self.assertTrue(all(entry["verified"] == 0 for entry in inventory["entries"]))
        self.assertTrue(all(entry["status"] != "runtime_verified" for entry in inventory["entries"]))
        for hop, status, confidence in (
            ("Cloudflare tunnel", "unknown", "unknown"),
            ("NGINX origin TLS", "source_reference", "static"),
            ("Istio Ambient HBONE", "source_reference", "static"),
        ):
            entry = next(item for item in inventory["entries"] if item["hop"] == hop)
            self.assertEqual(entry["status"], status)
            self.assertEqual(entry["confidence"], confidence)
        for service in ("checkoutservice", "frontend", "productcatalogservice", "shippingservice"):
            entry = next(item for item in inventory["entries"] if item["hop"] == f"Go service: {service}")
            self.assertEqual(entry["status"], "unknown")

    def test_system_cbom_binds_go_source_inventory_to_image_and_sbom_hashes(self):
        from security.image_evidence import build_evidence, build_system_cbom

        services = ("checkoutservice", "frontend", "productcatalogservice", "shippingservice")
        repository, revision = "example/quantumshield", "b" * 40
        sboms = {service: json.dumps({"bomFormat": "CycloneDX", "components": []}).encode()
                 for service in services}
        inventory = {
            "schema": "quantumshield.go-image-inventory.v2",
            "source": {"repository": repository, "revision": revision},
            "images": [{"service": service, "digest": {"sha256": str(index) * 64},
                        "sbom": {"sha256": hashlib.sha256(sboms[service]).hexdigest()}}
                       for index, service in enumerate(services, 1)],
        }
        signer_cbom = json.dumps({"image_sha256": "a" * 64,
                                  "entries": [{"component": "cryptography", "version": "50.0.2",
                                               "primitive": "ML-DSA-65", "source": "qshield/evidence.py",
                                               "status": "source_reference", "confidence": "static",
                                               "weight": 0.5, "verified": 0}]}).encode()

        system = json.loads(build_system_cbom(
            "a" * 64, ROOT, signer_cbom, json.dumps(inventory).encode(), sboms,
            repository, revision,
        ))

        self.assertEqual(system["coverage"], 80.0)
        self.assertEqual(system["runtime_coverage"], 0.0)
        self.assertEqual(system["verified_score"], 0.0)
        for service in services:
            entry = next(item for item in system["entries"] if item["hop"] == f"Go service: {service}")
            self.assertEqual(entry["status"], "source_reference")
            self.assertEqual(entry["confidence"], "static")
            self.assertEqual(entry["image_sha256"], str(services.index(service) + 1) * 64)
            self.assertEqual(entry["sbom_sha256"], hashlib.sha256(sboms[service]).hexdigest())
            self.assertEqual(entry["verified"], 0)

        orchestrator_sbom = b'{"bomFormat":"CycloneDX","components":[]}'
        cbom_bytes, statement_bytes = build_evidence(
            "a" * 64, orchestrator_sbom, ROOT / "src/ai-agent-orchestrator",
            repository, revision, json.dumps(inventory).encode(), sboms,
        )
        predicate = json.loads(statement_bytes)["predicate"]
        self.assertEqual(predicate["sha256"]["go-images.json"],
                         hashlib.sha256(json.dumps(inventory).encode()).hexdigest())
        self.assertEqual(predicate["sha256"]["system-cbom.json"],
                         hashlib.sha256(build_system_cbom(
                             "a" * 64, ROOT, cbom_bytes, json.dumps(inventory).encode(), sboms,
                             repository, revision,
                         )).hexdigest())

        inventory["images"][0]["sbom"]["sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            build_system_cbom("a" * 64, ROOT, signer_cbom, json.dumps(inventory).encode(),
                              sboms, repository, revision)

    def test_evidence_rejects_ambiguous_or_non_finite_sbom_json(self):
        service = ROOT / "src/ai-agent-orchestrator"
        for sbom in (
            b'{"bomFormat":"CycloneDX","bomFormat":"Other","components":[]}',
            b'{"bomFormat":"CycloneDX","components":[{"name":"cryptography","name":"other"}]}',
            b'{"bomFormat":"CycloneDX","components":[],"metadata":{"score":NaN}}',
            b'{"bomFormat":"CycloneDX","components":[],"metadata":{"score":Infinity}}',
            b'{"bomFormat":"CycloneDX","components":[],"metadata":{"score":1e9999}}',
        ):
            with self.subTest(sbom=sbom), self.assertRaises(ValueError):
                build_evidence("a" * 64, sbom, service, "example/quantumshield", "b" * 40)

    def test_cbom_unknown_component_reduces_coverage_without_claiming_runtime_readiness(self):
        service = ROOT / "src/ai-agent-orchestrator"
        sbom = b'{"bomFormat":"CycloneDX","components":[]}'

        cbom, _ = build_evidence("a" * 64, sbom, service, "example/quantumshield", "b" * 40)

        inventory = json.loads(cbom)
        self.assertEqual(inventory["verified_score"], 0)
        self.assertEqual(inventory["coverage"], 50)
        self.assertEqual(inventory["runtime_coverage"], 0)
        self.assertEqual(inventory["entries"][0]["status"], "unknown")

    def test_cbom_marks_conflicting_cryptography_versions_unknown(self):
        service = ROOT / "src/ai-agent-orchestrator"
        sbom = json.dumps({"bomFormat": "CycloneDX", "components": [
            {"name": "cryptography", "version": "50.0.2"},
            {"name": "cryptography", "version": "49.0.0"},
        ]}).encode()

        cbom, _ = build_evidence("a" * 64, sbom, service, "example/quantumshield", "b" * 40)

        inventory = json.loads(cbom)
        self.assertIsNone(inventory["entries"][0]["version"])
        self.assertEqual(inventory["entries"][0]["status"], "unknown")
        self.assertEqual(inventory["coverage"], 50)

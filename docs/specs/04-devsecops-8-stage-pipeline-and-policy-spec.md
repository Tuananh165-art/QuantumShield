# Pipeline, admission và runtime

## Local commit hooks

Install pre-commit, Hadolint v2.15.1, and Terraform; then run `pre-commit install` at the repository root. The pinned hooks scan staged changes with redacted Gitleaks output, lint staged Dockerfiles, and format staged Terraform files. Run `pre-commit run --all-files` to check the full repository. `terraform_fmt` may rewrite files; review and stage those formatting changes before committing.

## Tám stage

Statement `urn:quantumshield:pr-inventory:v2` và Go inventory `quantumshield.go-image-inventory.v2` ghi repository cùng full commit SHA do GitHub Actions cung cấp, bên cạnh OCI digest và hash SBOM/CBOM. Hai trường source này liên kết inventory với revision của workflow; chúng không xác minh danh tính builder và không biến chữ ký bằng khóa ephemeral của PR thành release provenance đáng tin cậy.

1. Gitleaks secret scan.
2. actionlint, security contract tests, Falco parser validation bằng image digest đã pin trong container `--network none`, và các fixture local không cần cluster/cloud.
3. Orchestrator pytest từ `uv.lock` đã ghim cả dependency bắc cầu.
4. Semgrep rule fixtures và SAST scan; xuất SARIF.
5. Trivy source dependency scan với ngưỡng HIGH/CRITICAL; xuất SARIF.
6. Kyverno admission fixtures, render aggregate, on-prem, security-ops, PQC NGINX, Ambient PQC, Cloudflare, MinIO và AWS overlays, Trivy config scan cho các manifest Kustomize đã render và Terraform; xuất SARIF.
7. Build bốn Go service hardened và orchestrator thành OCI archive; kiểm tra từng manifest digest, chạy Trivy HIGH/CRITICAL gate trên từng archive, sinh CycloneDX SBOM cho cả năm image và scoped CBOM cho forensic signer. Trước khi ký inventory, parser SBOM phải từ chối duplicate object keys và số JSON không hữu hạn.
8. Cosign installer v4.1.4 (action ghim commit SHA) cài Cosign v3.1.6; ký/xác minh statement orchestrator và inventory Go digest/SBOM hashes bằng key tạm và Sigstore bundle, rồi kiểm tra payload statement đã bị sửa thì verify thất bại. Key riêng và password được xóa ở shell exit.

`ci-pr.yaml` và `ci-main.yaml` chạy `go test -mod=readonly ./...` cùng `go vet -mod=readonly ./...` cho các module `checkoutservice`, `shippingservice`, `productcatalogservice` và `frontend`; module checkout được bao phủ cả test ở package con. Cả hai workflow ghim `actions/setup-go` vào đúng Go `1.27.1` như toolchain trong bốn `go.mod`. Stage actionlint trong `quantumshield-ci.yaml` lint mười workflow hiện hành: `ci-pr.yaml`, `ci-main.yaml`, `helm-chart-ci.yaml`, `kubevious-manifests-ci.yaml`, `kustomize-build-ci.yaml`, `quantumshield-ci.yaml`, `quantumshield-aws-foundation-audit.yaml`, `quantumshield-cni-ci.yaml`, `dast-pqc-verify.yaml` và `terraform-validate-ci.yaml`. Workflow GCP release kế thừa đã bị gỡ; publisher ECR là lệnh operator chạy cục bộ sau khi review. Bộ kiểm tra này là cấu hình CI; chỉ báo PASS sau khi GitHub Actions thực thi thành công.

`terraform-validate-ci.yaml` lint hai AWS Terraform root bằng TFLint 0.64.0 và AWS ruleset 0.50.0 trước fmt/validate/contract tests. Action và binary được pin; AWS plugin dùng version pin cùng chữ ký release; plugin cache được khóa theo `.tflint.hcl`.

Shared TFLint config requires provider default tags `Project` and `Layer`, forbids inline ingress/egress rules in `aws_security_group`, and rejects deprecated `aws_security_group_rule` resources. Security-group rules use standalone ingress/egress resources.

Semgrep/Trivy report được upload thành artifact bảy ngày ngay cả khi gate fail; artifact chỉ chứa report của scan đã chạy tới thời điểm dừng. SARIF không được gửi vào GitHub Code Scanning vì PR workflow chỉ có `contents: read`. Gitleaks chỉ ghi kết quả trong log, không đưa vị trí/chuỗi secret vào artifact. Mỗi gate ghi version, exit status và ngưỡng. CI dùng `uv.lock` và kiểm tra lock trước khi chạy. PR không có cloud credentials. Tắt GKE upstream trigger trước khi CI fork hoạt động. Pipeline tám stage này không deploy GitOps, không tạo release provenance đáng tin cậy, và không thay cho kiểm tra runtime DAST/PQC.

Cosign v3 ký blob theo Sigstore bundle và dùng transparency log mặc định. Statement orchestrator ghi tên package, OCI digest, predicate type, scope key PR dùng một lần, repository/revision do GitHub Actions cung cấp và SHA-256 của SBOM/CBOM; không chứa SBOM, CBOM, source content hay credential. Inventory Go riêng được ký cũng ghi repository/revision cùng tên service, OCI digest và SHA-256 của SBOM. Hai payload này không chứng minh danh tính builder; key PR dùng một lần vẫn không đáng tin cho release. Artifact PR giữ statement, inventory, bundle, SBOM và public key để xác minh độc lập; private key/password bị loại khỏi artifact và xóa khi shell thoát. Rekor record là công khai và không thể thu hồi/xóa, vì vậy chỉ metadata inventory công khai đã giới hạn ở trên được ký.

`.github/workflows/dast-pqc-verify.yaml` là gate riêng chạy trong container local của GitHub-hosted runner: build gateway NGINX đã pin, lưu archive để tạo CycloneDX SBOM và hash, quét HIGH/CRITICAL bằng Trivy 0.61.1 trước khi chạy container, upload SBOM/SARIF/checksum tối đa bảy ngày kể cả khi gate fail, kiểm tra Nuclei template bằng Nuclei 3.11.1 đã xác minh checksum, chạy Nuclei chỉ tới `127.0.0.1`, và chứng minh TLS 1.3 thương lượng `X25519MLKEM768` trong khi client chỉ có `X25519` bị từ chối. Job chỉ có quyền `contents: read`, không nhận cloud credentials, không deploy Kubernetes, và dùng chứng thư/key tự ký tạm thời được xóa khi kết thúc. Gate này kiểm tra đúng image/config trong repository; nó không chứng minh TLS của public endpoint, Istio HBONE, EKS hay bất kỳ môi trường triển khai nào.

Mọi GitHub Action trong pipeline phải được ghim vào commit SHA đủ 40 ký tự; giữ release tag dưới dạng comment để người review đọc được version.

Kyverno CEL `ValidatingPolicy` yêu cầu non-root/no privileged và image digest, giữ default-deny, network/quarantine state, từ chối xóa Pod `quarantined` cho tới khi incident đóng và Pod được release, bảo vệ NetworkPolicy ownership và Service selector. Bộ CLI fixture kiểm tra cả DELETE `pass/fail` trên ValidatingPolicy bằng Kyverno CLI 1.20.0; live admission cần cài CRD/controller và vẫn là gate riêng. Policy ký image dùng `ImageValidatingPolicy` nhưng vẫn bị chặn đến khi owner cấp glob first-party và Cosign public key riêng. Exclude namespace hệ thống có kiểm soát. Không gán first-party provenance cho ảnh upstream chưa ký.

Falco 0.45.2 chạy explicit `driver.kind=modern_ebpf`, least-privileged capability set, không dùng driver-loader; kernel BPF/capability acceptance là gate runtime riêng. Bốn custom rules nhận diện canary read marker `/app/.env.backup`, payment honey-secret read `/usr/src/app/.env.backup`, credential path read hoặc suspicious child process trong `paymentservice`, và connect tới remote port ngoài baseline. Alert chỉ ghi namespace, tên và Pod UID; không ghi path, process name, args, IP hay nội dung file. Egress port baseline phải được rà soát với CNI flow thực tế. Falcosidekick gửi payload giới hạn. Thiếu kernel/driver hoặc probe xác nhận ghi `BLOCKED`.

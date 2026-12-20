# PQC, khóa và CBOM

FIPS 203 ML-KEM-768 dùng hybrid `X25519MLKEM768`. FIPS 204 ML-DSA-65 ký manifest. Tên thuật toán không khẳng định module được chứng nhận FIPS.

## Các lớp crypto và ranh giới tuyên bố

| Lớp / thành phần | Vị trí trong repo | Cấu hình đang có | Gate chứng minh | Điều chưa được suy ra |
|---|---|---|---|---|
| Tunnel North-South | `kustomize/overlays/onprem-cloudflare`, `aws-cloudflare` | Opt-in `cloudflared` QUIC với `--post-quantum`; allowlist UDP/7844 riêng | Kết nối tunnel thật và negotiated/transport evidence từ client tới edge | Không chứng minh origin TLS hay Cloudflare edge dùng hybrid với mọi client |
| Gateway TLS | `kustomize/components/pqc-nginx/nginx.conf` | TLS 1.3, OpenSSL 3.5+, chỉ `X25519MLKEM768` | CA + hostname verify; hybrid handshake pass; classical-only `X25519` fail | Source/config build không chứng minh endpoint public hoặc AWS đang chạy |
| East-West mesh | `kustomize/components/istio-ambient-pqc` | Ambient pilot, `COMPLIANCE_POLICY=pqc`, SPIFFE authorization | Probe HBONE ghi nhận TLS/group cùng kiểm tra SPIFFE allow/deny | Không chứng minh các service ngoài profile đã enroll hoặc mọi hop được bảo vệ |
| 4 Go services | `frontend`, `checkoutservice`, `productcatalogservice`, `shippingservice` | Go toolchain `1.27.1`, distroless/non-root image; PQC truyền tải do hạ tầng đảm nhiệm | Image digest/toolchain scan và packet/mesh probe từng route | Không có primitive ML-KEM riêng trong business code; toolchain mới không tự tạo PQC |
| Evidence signing | `src/ai-agent-orchestrator/qshield/evidence.py` | `cryptography` ML-DSA-65, canonical manifest, SHA-256 | Verify signature bằng pinned public key trên đúng manifest/archive | Chữ ký không chứng minh nguồn artifact đúng hoặc storage WORM đã bật |

Client–Cloudflare, tunnel–Cloudflare, tunnel–origin, gateway, HBONE, service application và evidence signing là các hop/primitive riêng. CBOM không được gộp chúng thành một kết luận “end-to-end PQC”. Chỉ verifier có trust root riêng xác minh proof đã ký, gắn đúng slot, image digest, cluster incarnation và receipt mới được đặt component ở `runtime_verified`. Probe hoặc operator report chưa được xác minh không nhận runtime credit.

| Hop | Cấu hình | Bằng chứng |
|---|---|---|
| Client–Cloudflare | TLS 1.3, tùy client/edge | Negotiated group |
| cloudflared–Cloudflare | QUIC, `--post-quantum` | Không fallback cổ điển |
| cloudflared–origin | TLS hoặc origin local | Kiểm tra riêng, công bố nếu plaintext |
| NGINX `:8443` | TLS 1.3, OpenSSL 3.5+, hybrid group duy nhất | Hybrid pass, classical fail |
| HBONE | `COMPLIANCE_POLICY=pqc` pilot/ztunnel | Group, TLS, SPIFFE AuthZ |

Private key chỉ mount từ secret manager/tmpfs, không commit, log, bake vào image hay checkpoint. Forensics MCP dùng `evidence-public-keys.json` để pin tối đa 32 public key ML-DSA-65 theo `kid` (24 hex ký tự đầu của SHA-256 public key); ring phải chứa public key của active signer. Rotation tạo ring chứa active key mới và key cũ trong thời gian overlap; sau đó rollout ring bỏ key cũ để revoke. Verifier chỉ tin các key trong ring nên Pod cũ cũng ngừng chấp nhận key sau khi ring cập nhật. Keyring sai định dạng, active key không được pin, key id không khớp, key bị revoke hoặc chữ ký lỗi đều làm evidence unverified.

CBOM ghi `component`, `version`, `primitive`, `hop`, `source`, `status`, `confidence`, `weight`, `verified`. `score = 100 × Σ(weight_i × verified_i) / Σ(weight_i)`, mỗi `verified_i` nằm trong `[0,1]`; tổng weight phải bằng 1. Thiếu bằng chứng đặt `status=unknown`, `confidence=unknown`, `verified=0`. `coverage` là phần trăm tổng trọng số có `status != unknown`; `runtime_coverage` là phần trăm trọng số có `status=runtime_verified`. `source_reference` dùng `confidence=static` và `verified=0`, nên nó tăng inventory coverage nhưng không tăng score/runtime coverage.

Go entry CI có thể kèm `image_sha256` và `sbom_sha256`; system CBOM có thể kèm `go_image_inventory_sha256`. Consumer chỉ chấp nhận các trường này theo cặp trên đúng Go service/source path với `source_reference`, `confidence=static`, `verified=0`; nếu có inventory hash thì cả bốn Go slot phải được bind. Các hash là tham chiếu inventory, không được cấp runtime credit.

### Trọng số Quantum Readiness toàn hệ thống

CBOM hệ thống giữ mẫu số cố định theo nguyên tắc 80% hạ tầng / 20% ứng dụng và DFIR. Thiếu thành phần không làm tổng trọng số giảm; thiếu bằng chứng runtime đặt `verified=0`. Phân bổ hiện tại:

| Lớp | Thành phần | Weight | Bằng chứng hiện có |
|---|---|---:|---|
| Hạ tầng | Cloudflare QUIC post-quantum tunnel | 0.20 | Config reference; cần probe tunnel thực để runtime credit |
| Hạ tầng | NGINX origin TLS `X25519MLKEM768` | 0.20 | Config reference; cần CA/hostname-verified hybrid handshake và classical-only negative probe |
| Hạ tầng | Istio Ambient HBONE PQC | 0.40 | Config reference; cần HBONE/group và SPIFFE allow/deny runtime receipt |
| Ứng dụng | `checkoutservice` | 0.025 | Digest image + SBOM trong Go inventory được ký; chỉ là build/source reference |
| Ứng dụng | `frontend` | 0.025 | Digest image + SBOM trong Go inventory được ký; chỉ là build/source reference |
| Ứng dụng | `productcatalogservice` | 0.025 | Digest image + SBOM trong Go inventory được ký; chỉ là build/source reference |
| Ứng dụng | `shippingservice` | 0.025 | Digest image + SBOM trong Go inventory được ký; chỉ là build/source reference |
| DFIR | ML-DSA-65 forensic manifest signer | 0.10 | Static source + dependency/SBOM reference; runtime signature verification chưa nhận credit |

Tổng hạ tầng là 0.80; tổng ứng dụng/DFIR là 0.20. CBOM phụ `orchestrator forensic signer` vẫn giữ hai primitive ML-DSA-65/SHA-256 với weight 0.50 mỗi primitive để kiểm kê image signer; nó không thay thế system CBOM. `system-cbom.json` được gắn cùng orchestrator image digest và hash nằm trong in-toto statement cùng SBOM/CBOM signer. System CBOM giữ hash của `go-images.json`; statement cũng giữ hash của inventory đó, và CI ký/verify inventory bằng cùng khóa tạm của PR. Mỗi Go slot chỉ được đánh dấu `source_reference` khi danh sách service, source revision, OCI digest và byte-hash của CycloneDX SBOM đều khớp.

CI chỉ đánh dấu `source_reference` khi cấu hình hạ tầng có marker PQC dự kiến hoặc Go image inventory cùng SBOM khớp source revision; mọi entry vẫn có `verified=0`. Đây không phải runtime proof hay bằng chứng Go có primitive PQC riêng. Local inventory không có manifest CI thì giữ bốn Go slot `unknown`. Exporter chấp nhận đúng hồ sơ cố định tám slot `quantumshield-system` (Cloudflare 0.20, NGINX 0.20, Ambient HBONE 0.40, bốn Go service 0.025 mỗi service, DFIR signer 0.10), đồng thời từ chối `runtime_verified` tự khai trong CBOM. Runtime score chỉ đến từ readiness report ML-DSA-65 riêng, chữ ký được xác minh bằng readiness keyring, raw report hash được pin trong trust config, deployment ID trùng và report còn hạn. Trust config đối chiếu subject digest kỳ vọng theo slot; mỗi slot đạt nhận toàn bộ weight cố định, slot vắng nhận 0. Không dùng khóa DFIR làm readiness authority. Issuer hỗ trợ Cloudflare tunnel (0.20), NGINX origin TLS (0.20) và ML-DSA-65 forensic signer (0.10). DFIR credit yêu cầu receipt capture mới, envelope và manifest đúng contract, chữ ký receipt xác minh bằng keyring công khai DFIR riêng, đồng thời report readiness được ký và pin độc lập. Provenance `local_mock` chứng minh signer hoạt động trong capture local; không chứng minh WORM, S3, MinIO hay tính bền sau restart. Mã verifier Cloudflare đã hỗ trợ nhưng chưa có receipt runtime hoặc owner trust pin; slot Ambient HBONE và Go chưa có verifier nên vẫn nhận 0. Trust config do owner/GitOps quản lý độc lập với report. Deployment ID của report lấy từ kube-system namespace UID, image digest và Deployment template digest của NGINX; subject TLS còn bind immutable image ID của client OpenSSL (null chỉ khi OpenSSL chạy trên host). Tạo lại cluster hoặc đổi template/image/client yêu cầu report/trust mới. Report hết hạn sau một giờ. Metric là kết quả đo đã ký gần nhất cho rollout được owner pin, không phải live query của Kubernetes; owner phải vô hiệu hóa trust khi rollout trước lần đo mới. Thiếu report, keyring, proof, trust pin hoặc subject match thì runtime score/coverage bằng 0.

CBOM file phải là UTF-8 JSON không có khóa object trùng hoặc số không hữu hạn ở bất kỳ cấp nào trước khi model validation và tính readiness metrics.


## Istio Ambient cryptographic limits

Istio 1.32.1 bật `COMPLIANCE_POLICY=pqc` ở chế độ experimental; khi mesh mTLS thành công, chính sách yêu cầu TLS 1.3 và X25519MLKEM768, không fallback classical. Chính sách này không đổi loại khóa chứng thư workload Ambient: ztunnel hiện cấp workload certificate P-256, và Istio chưa hỗ trợ chữ ký workload certificate bằng ML-DSA. QuantumShield chỉ mô tả đây là pilot key-exchange PQ strict; không tuyên bố chữ ký workload PQ, module FIPS validated hay PQC toàn hệ thống. Xem [cập nhật PQC của Istio](https://istio.io/latest/blog/2026/pqc-update/).

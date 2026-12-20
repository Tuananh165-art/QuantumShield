# Hợp đồng dữ liệu và giao diện

Namespace `boutique`, vận hành `security-ops`. MCP ports 8000–8004 theo thứ tự k8s, forensics, GitHub, containment, Trivy. Orchestrator 8080, Falco sidekick 2801, MinIO 9000/9001, NGINX 8443, HBONE 15008. Port service Boutique lấy từ manifest base và phải đối chiếu bằng test.

## Contract 1 — Falco webhook

Body là JSON object UTF-8, tối đa 1 MiB; parser từ chối duplicate key, `NaN`, `Infinity` và số parse thành float không hữu hạn. Schema allowlist `FalcoAlert`:

```json
{
  "uuid": "string 1..128",
  "source": "^[a-z0-9_-]{1,64}$",
  "rule": "string 1..512",
  "priority": "Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug",
  "output": "string 0..16384, không persist nguyên văn",
  "output_fields": "object tối đa 128 keys; key <=128; scalar string|integer|float|boolean|null; string value <=4096",
  "provenance": "falco|synthetic_replay|local_canary (server-assigned)"
}
```

`output_fields` nhận object tối đa 128 khóa; mỗi khóa dài tối đa 128 ký tự. Giá trị là `string | integer | float | boolean | null`; chỉ string bị giới hạn 4096 ký tự. Target cần `k8s.ns.name`, `k8s.pod.name`, `k8s.pod.uid` đều là string; namespace phải đúng `boutique`. Tên Pod theo pattern `^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`, dài 1..253 ký tự. Chỉ priority `Emergency/Alert/Critical/Error/Warning` tạo incident; priority thấp trả `IGNORED_LOW_PRIORITY`. Dedup key gồm provenance, rule, namespace, Pod UID trong 60 giây. Falco HMAC dùng `X-Quantumshield-Signature: sha256=<hex>` trên raw body; Falcosidekick dùng header `X-Quantumshield-Falco-Token`; credentials khác nhau. HTTP: `202` accepted/ignored, `400` JSON/schema sai, `401` auth sai, `413` body quá cỡ, `422` target ngoài allowlist, `429` rate-limit, `503` auth chưa cấu hình.

Static status `PASS/FAIL/SKIP/BLOCKED`. Runtime `EVIDENCE_VERIFIED/APPLIED_UNVERIFIED/ISOLATED_VERIFIED/REJECTED_STALE_UID`. HTTP accepted không đồng nghĩa runtime verified.

Frontend session and currency cookies use `Path=/`, `HttpOnly`, and `SameSite=Lax`; `Secure` is on by default and can be disabled only with `SECURE_COOKIES=false` for the local HTTP on-prem demo. Cloud overlays must retain the secure default.

The currency form redirect reduces an HTTP(S) Referer to a validated local request path; external, protocol-relative, malformed, and backslash paths fall back to the application root.

Shopping Assistant text and Product Catalog name/description values are untrusted. Browser rendering uses text nodes; the frontend must not interpolate them into `innerHTML`.

Frontend `POST /bot` caps request and upstream response bodies at 1 MiB each, applies a 30-second upstream deadline, refuses redirects, and does not write prompt/response bodies to logs. Oversized input returns `413`; failed or oversized assistant responses return `502`.

Frontend HTTP server applies bounded read-header/read/write/idle timeouts and a 32 KiB header limit; write timeout exceeds the assistant upstream deadline.

Falco `POST /webhook/falco`: bounded body, priority Warning+, dedup theo provenance/rule/namespace/UID trong 60s để replay không gộp với Falco thật. HTTP `202` accepted, `400` malformed, `413` oversize, `401/403` denied, `429` limited.

Incident rows keep an allowlisted summary: source, provenance, priority, redacted rule, and SHA-256 of raw output. Before the runtime's first LangGraph invocation, checkpoints receive only source, priority, and that output digest; the rule and provenance are omitted. Raw Falco UUID/output/output_fields are not persisted. Startup migrations redact legacy rules/RCA strings, then re-key dedup rows to include provenance before serving incidents. This is logical SQLite row sanitization; it does not guarantee forensic erasure of older WAL or free-page bytes.

Webhook intake and authenticated operator actions use independent rate-limit buckets so valid alert floods cannot consume the operator's decision, release, or isolation-verification budget.

Operator `POST /api/incidents/{id}/decision` cũng giới hạn body cùng ngưỡng tối đa 1 MiB; JSON sai hoặc body không phải object trả `400`, body quá cỡ trả `413` trước khi validate approval. Với incident `NEEDS_APPROVAL`, server gán `expires_at` theo đồng hồ server với TTL 5 phút; client không gửi hoặc chọn TTL. Không bật workflow thì API trả `APPROVED` hoặc `REJECTED` theo trạng thái incident đã lưu; retry cùng quyết định là idempotent. Khi workflow chạy, response có thể là trạng thái containment cuối cùng. Nếu resume workflow lỗi hoặc không chấp nhận quyết định, API trả `502`, incident chuyển `WORKFLOW_FAILED` nhưng giữ approval; operator có thể retry đúng payload đã lưu trong thời hạn approval, dashboard không tự gia hạn expiry.

Operator `POST /api/incidents/{id}/isolation-verification` nhận report có schema đóng, yêu cầu Bearer token và dùng chung giới hạn tần suất ingress, incident/cluster/namespace/Pod UID khớp, UID nguồn/sibling riêng biệt, digest BusyBox probe đã pin, timestamp trong 10 phút và toàn bộ packet/positive-control/cleanup checks thành công. Trước khi ghi trạng thái, API gọi k8s-mcp xác minh lại UID/resourceVersion target còn quarantined, EndpointSlice không chọn target và sibling duy nhất vẫn Ready/active; MCP lỗi hoặc unavailable thì request không được ghi. Chỉ chuyển từ `APPLIED_UNVERIFIED` sang `ISOLATED_VERIFIED`, lưu report cùng incident và tăng metric một lần. Packet result vẫn là operator attestation sau probe local.

LangGraph contract hiện hành đúng theo `qshield/graph.py`; trường là tùy chọn giữa các node (`total=False`) và giữ đúng key dưới đây:

```python
from typing import Any, TypedDict

class AgentState(TypedDict, total=False):
    incident_id: str
    event: dict[str, Any]              # chỉ gồm source, priority, output_sha256
    target: dict[str, Any]             # PodTarget đã kiểm tra namespace/UID
    evidence: dict[str, Any]           # receipt đã allowlist; không chứa archive bytes
    evidence_status: str
    rca: dict[str, Any]                # RCAReport đã validate
    approval: dict[str, Any]           # ApprovalDecision đã bind incident/UID/RV/digest/action/expiry
    approval_status: str
    containment_status: str
    remediation: dict[str, Any]        # local preview; không phải PR thật
    remediation_status: str
    errors: list[str]                  # thông báo tổng quát, không exception/raw payload
```

`thread_id` trong LangGraph `configurable` là chính UUID incident. Webhook event trước node đầu chỉ cho phép `source`, `priority`, `output_sha256`; triage áp dụng lại allowlist. Không có `source`, `cluster`, `namespace`, `pod_name`, `pod_uid`, `pr_ref` hay timestamp phẳng trong `AgentState`; target/evidence là object lồng nhau. Checkpoint không chứa raw Falco UUID/output/output_fields, log archive bytes, token hoặc signing key. SQLite checkpoint phải dùng strict msgpack, file permission `0600` và một Uvicorn worker.

## Contract 3 — MCP tools

Mọi MCP chạy Streamable HTTP `/mcp`, request body tối đa 64 KiB, một bearer token riêng; chỉ `GET /healthz` bỏ qua auth. Schema Pydantic đóng cho `PodTarget`:

```json
{
  "cluster": "string, 1..64",
  "namespace": "boutique",
"name": "pattern ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$, 1..253 ký tự",
  "uid": "UUID",
  "resource_version": "string tối đa 128 hoặc null"
}
```

| Server/tool | Input | Output chính xác | Lỗi/giới hạn |
|---|---|---|---|
| k8s `inspect_pod` | `{ "target": PodTarget }` | `{target, network_state, items:[ItemDescriptor], images:[{container,digest}], provenance:"kubernetes_api"}` | Chỉ namespace `boutique`; tối đa 8 container; Pod UID/RV phải còn khớp; digest thiếu sẽ là `null` và chặn RCA |
| k8s `verify_isolation_target` | `{ "target": PodTarget, "sibling_pod_uid": "UUID" }` | `{target_uid,target_resource_version,target_network_state:"quarantined",service_excludes_target:true,sibling_uid,sibling_active:true,provenance:"kubernetes_api"}` | Sibling phải khác target; target Running/Ready/chưa xóa; EndpointSlice chỉ có một sibling Ready và IP khớp Pod |
| forensics `capture_and_sign_pod_forensics` | `{ "target": PodTarget }` | `{status:"EVIDENCE_VERIFIED",version_id,archive_sha256,object_key,manifest,signature,provenance}` | Snapshot log mỗi container tối đa 16 KiB; 32 Event; 8 container; archive nén tối đa theo `MAX_ARCHIVE_BYTES`; WORM/signature/retention lỗi fail closed |
| forensics `verify_forensic_evidence` | `{ "receipt": EvidenceReceipt }` | `{status:"EVIDENCE_VERIFIED",version_id,archive_sha256,target,provenance}` | Đọc lại đúng object version, hash, ML-DSA keyring/signature và retention; receipt sai bị từ chối |
| containment `isolate_pod_network` | `{target,approval,evidence_sha256,approval_hmac}` | `{status:"APPLIED_UNVERIFIED",target,network_state:"quarantined"}` hoặc trạng thái stale/unknown | Chỉ action `isolate_pod_network`; approval HMAC và UID/RV/label JSON Patch precondition; không nhận YAML |
| containment `release_pod_isolation` | `{target,approval,evidence_sha256,approval_hmac}` | `{status:"RELEASED_UNVERIFIED",target,network_state:"active"}` hoặc trạng thái stale/unknown | Chỉ action `release_pod_isolation`, chỉ sau workflow/API cho phép release; packet restoration vẫn chưa verified |
| GitHub `preview_remediation_pr` | `{ "incident_id": "UUID", "mode": "mock" }` | `{status:"PREVIEW",provenance:"local_mock",branch,title}` | Chỉ mock preview; không gọi GitHub, không mở branch/PR |
| Trivy `read_image_scan` | `{ "image_digest": "sha256:" + 64 lowercase hex }` | `{image_digest,source_report_sha256,vulnerabilities_by_severity,provenance:"local_report"}` | Report UTF-8 JSON tối đa 16 KiB; exact digest, version/schema 1, khóa không trùng; severity chỉ `UNKNOWN/LOW/MEDIUM/HIGH/CRITICAL` |

`ApprovalDecision` có `decision: approve|reject`, `actor` 1..128, `incident_id` 1..64, `pod_uid: UUID`, `resource_version` 1..128, `evidence_sha256` 64 lowercase hex, `action: isolate_pod_network`, `expires_at` ISO-8601 có timezone và không quá 5 phút. `ReleaseDecision` dùng cùng binding nhưng action là `release_pod_isolation`. Cả hai từ chối field dư. MCP transport timeout/429/5xx map thành `{status:"RETRYABLE_TRANSPORT_ERROR"}`; containment write có kết quả không xác định dùng `APPLY_OUTCOME_UNKNOWN`; lỗi validation/auth/RBAC là lỗi vĩnh viễn, không retry tự động.

`RCAReport` dùng `extra="forbid"`: `summary` 1..2000 ký tự; `severity` thuộc `low|medium|high|critical`; `confidence` từ 0 đến 1; `findings`, `evidence_refs`, `uncertainty` mỗi list tối đa 20 phần tử; `recommended_action` thuộc `observe|isolate_pod`.

Orchestrator chỉ lưu evidence có provenance `local_mock`, `aws_s3_object_lock` hoặc `minio_object_lock`, và provenance từ receipt capture phải trùng với kết quả verify của forensics MCP. Nhãn `EVIDENCE_VERIFIED` xác nhận archive/signature/retention theo adapter; hai provenance Object Lock biểu thị storage WORM thật. On-prem mặc định dùng `local_mock`; overlay `kustomize/overlays/onprem-minio` chọn MinIO Object Lock qua HTTPS nội bộ và Secret riêng. Bucket MinIO phải bật versioning/Object Lock với COMPLIANCE retention trước khi ghi; kiểm tra receipt runtime mới xác nhận cấu hình storage.

## Contract 4 — Evidence manifest và chữ ký

`canonical_json` là UTF-8, `ensure_ascii=False`, sort object keys, separators `(',', ':')`, `allow_nan=False`; duplicate key và số không hữu hạn bị từ chối trước validation. Manifest có đúng các key:

```json
{
  "schema_version": "1",
  "captured_at": "RFC3339 UTC",
  "target": "PodTarget đã pin resource_version",
  "archive_sha256": "64 lowercase hex",
  "archive_size": "integer 0..4194304",
  "retention_until": "RFC3339 UTC",
  "object_key": "key dưới prefix cấu hình và content-addressed theo archive SHA-256",
  "storage_version_id": "version khác null/rỗng",
  "signer_key_id": "24 lowercase hex đầu của SHA-256 public key",
  "items": [{"name":"1..64","source":"kubernetes_api|falco_webhook|local_fixture",
    "size":"integer 0..16777216","truncated":"boolean",
    "status":"collected|truncated|unavailable","sha256":"optional 64 lowercase hex"}]
}
```

`items` tối đa 64. Envelope chữ ký có đúng `{algorithm:"ML-DSA-65", key_id, manifest_sha256, signature_base64}`; digest là SHA-256 trên canonical manifest, chữ ký base64 giải mã đúng 3309 byte và chuỗi mã hóa dài 4412 ký tự. Receipt capture bọc `{status:"EVIDENCE_VERIFIED",version_id,archive_sha256,object_key,manifest,signature,provenance}`. Verify phải đọc đúng object version, đối chiếu archive digest, keyring và retention; tên trạng thái không tự chứng minh provider Object Lock nếu provenance là `local_mock`.

## Contract 5 — RCA và HTTP API

`RCAReport` có `summary` 1..2000, `severity: low|medium|high|critical`, `confidence: 0..1`, list `findings/evidence_refs/uncertainty` tối đa 20 mỗi list, và `recommended_action: observe|isolate_pod`; field dư bị từ chối.

| Method/path | Auth/input | Kết quả và lỗi chính |
|---|---|---|
| `POST /webhook/falco` | HMAC header + bounded Falco JSON | `202` accepted; status details ở Contract 1 |
| `POST /webhook/falcosidekick` | Falco forwarder token riêng + JSON | `202`, auth mismatch `401` |
| `POST /webhook/replay` | Operator bearer; chỉ local khi replay bật | `202`; endpoint `404` khi tắt |
| `GET /healthz`, `GET /readyz` | Không auth | Liveness; readiness `503` khi SQLite hoặc required credentials chưa sẵn sàng |
| `GET /metrics` | Không auth; bounded aggregate | Prometheus text; không PII/resource UID labels |
| `GET /ui` | UI shell; dữ liệu vẫn yêu cầu API bearer | Dashboard local |
| `GET /api/incidents?limit=1..100` | Operator bearer | Danh sách incident đã redact |
| `GET /api/incidents/{id}` | Operator bearer | Detail hoặc `404` |
| `POST /api/incidents/{id}/decision` | Operator bearer + ApprovalDecision JSON <=1 MiB | `400/409/413/429/502/503`; TTL do server đặt <=5 phút |
| `POST /api/incidents/{id}/release` | Operator bearer | Chỉ `ISOLATED_VERIFIED`; `409` nếu binding/state sai |
| `POST /api/incidents/{id}/isolation-verification` | Operator bearer + IsolationProbeReport JSON <=1 MiB | `ISOLATED_VERIFIED` chỉ sau packet report và k8s-MCP recheck |

Metric names gồm `quantumshield_cbom_available`, `quantumshield_readiness_score`, `quantumshield_readiness_coverage`, `quantumshield_readiness_runtime_coverage`, `quantumshield_forensics_signed_total`, `quantumshield_incidents_total{result="accepted|rejected"}`, `quantumshield_pods_isolated_total`. `forensics_signed_total` đếm incident có evidence đã ký/xác minh được lưu bền vững; inventory coverage chỉ phản ánh CBOM chưa ký, còn readiness score/runtime coverage cần report/trust riêng theo Contract 6. Mọi metric này là telemetry, không thay thế admission hay containment checks.

## Contract 7 — PQC DAST receipt

`pqc-handshake-evidence.json` do `security/pqc_evidence.py` sinh sau khi CI-local NGINX container qua hai phép thử: certificate chain/hostname `localhost` xác minh được và TLS 1.3 thương lượng `X25519MLKEM768`; client chỉ cho `X25519` phải bị từ chối bằng alert handshake rõ ràng. Receipt có schema `quantumshield.pqc-handshake-evidence.v1`, scope bắt buộc `ci_local_container`, source revision 40 ký tự lowercase hex, SHA-256 saved image archive, timestamp UTC, hashes SHA-256 của hai output OpenSSL, cùng `runtime_deployment_verified=false`. OpenSSL output được giới hạn 65,536 bytes; không đưa raw output vào receipt. Artifact này chỉ chứng minh image/container test trong CI, không xác minh Pod đã triển khai, HBONE hay tunnel Cloudflare; không tự cập nhật system CBOM runtime credit.

```json
{
  "schema": "quantumshield.pqc-handshake-evidence.v1",
  "scope": "ci_local_container",
  "status": "PASS",
  "component": "nginx-pqc-gateway",
  "source_revision": "40 lowercase hex",
  "image_archive_sha256": "64 lowercase hex",
  "observed_at_utc": "RFC3339 UTC",
  "protocol": "TLSv1.3",
  "hostname": "localhost",
  "certificate_chain_verified": true,
  "hybrid_group": "X25519MLKEM768",
  "hybrid_output_sha256": "64 lowercase hex",
  "classical_group": "X25519",
  "classical_only_rejected": true,
  "classical_output_sha256": "64 lowercase hex",
  "runtime_deployment_verified": false
}
```

## Contract 6 — CBOM

```json
{
  "image_sha256": "64 lowercase hex",
  "scope": "string 1..256",
  "entries": [{
    "component": "string 1..256",
    "version": "string <=128 hoặc null",
    "primitive": "string 1..128",
    "hop": "string 1..128",
    "source": "string 1..256",
    "status": "source_reference|runtime_verified|unknown",
    "confidence": "static|runtime|unknown",
    "weight": "float (0,1]",
    "verified": "float [0,1]"
  }],
  "verified_score": "float [0,100]",
  "coverage": "float [0,100]",
  "runtime_coverage": "float [0,100]"
}
```

`entries` có 1..64 phần tử, tổng `weight` phải bằng 1 với sai số tối đa `0.000001`. `unknown` bắt buộc `confidence=unknown` và `verified=0`; `source_reference` bắt buộc `confidence=static` và `verified=0`. `runtime_verified` tự khai trong CBOM luôn bị từ chối. Runtime credit chỉ lấy từ `QS_READINESS_REPORT_PATH` và `QS_READINESS_TRUST_PATH`: signed report phải có schema `quantumshield.readiness-report.v1`, ML-DSA-65 signature hợp lệ, key nằm trong readiness keyring riêng, raw report SHA-256 trùng `approved_report_sha256`, deployment ID khớp, timestamp không tương lai/quá hạn và subject digest khớp trust config. Trust config dùng schema `quantumshield.readiness-trust.v1`, được quản lý độc lập với report và không dùng DFIR key. Mỗi slot đạt nhận đúng weight hệ thống; slot thiếu proof là 0. Hiện `NGINX origin TLS`, `Cloudflare tunnel` và `forensic manifest` có loại proof được hỗ trợ. Consumer chấp nhận đúng `scope=quantumshield-system` với tám slot/component/primitive/weight cố định: Cloudflare 0.20, NGINX 0.20, Ambient HBONE 0.40, bốn Go service 0.025 mỗi service, và DFIR signer 0.10. Profile không đầy đủ hoặc weight tùy ý làm CBOM unavailable. File tối đa 65,536 byte, UTF-8; duplicate object key, non-finite number, JSON sai cú pháp hoặc quá sâu đều bị từ chối theo đường fail-closed. Exporter tự tính lại score/coverage/runtime coverage và chỉ chấp nhận giá trị khai báo CBOM lệch tối đa 0.01; sai lệch làm CBOM unavailable với metrics bằng 0. Proof không hợp lệ giữ inventory coverage của CBOM hợp lệ nhưng cho runtime score/coverage bằng 0.

CI tạo `cbom.json` scope `orchestrator forensic signer` (hai entry ML-DSA-65/SHA-256, weight 0.5 mỗi entry) và `system-cbom.json` scope `quantumshield-system`. System CBOM có trọng số cố định hạ tầng 0.80 (Cloudflare 0.20, NGINX 0.20, Ambient HBONE 0.40) và ứng dụng/DFIR 0.20 (bốn Go service 0.025 mỗi service, ML-DSA signer 0.10). Cả hai artifact gắn orchestrator image digest; `system-cbom.json` hash nằm trong in-toto statement. CI source reference và unknown đều có `verified=0`; runtime receipt không nằm trong CBOM CI. Chỉ readiness report riêng có trust pin mới cộng điểm runtime. Thiếu proof cho slot giữ weight đó ở 0. Metric là báo cáo, không được dùng làm policy/admission decision.

### Signed runtime readiness report

```json
{
  "manifest": {
    "schema_version": "quantumshield.readiness-report.v1",
    "deployment_id": "64 lowercase hex",
    "observed_at_epoch_s": 1797033600,
    "signer_key_id": "24 lowercase hex",
    "slots": {
      "NGINX origin TLS": {
        "kind": "pqc_nginx_deployment_tls_v1",
        "subject_sha256": "64 lowercase hex",
        "receipt_sha256": "64 lowercase hex"
      }
    }
  },
  "signature": {"algorithm": "ML-DSA-65", "key_id": "24 lowercase hex", "manifest_sha256": "64 lowercase hex", "signature_base64": "base64"}
}
```

The separate `quantumshield.readiness-trust.v1` file pins `deployment_id`, the exact raw report SHA-256, maximum age (at most one hour), expected subject digest and readiness public keyring. NGINX subject digest is SHA-256 of canonical JSON containing the observed image digest and Deployment template digest. Deployment ID is SHA-256 over canonical JSON containing the `kube-system` namespace UID, image digest and Deployment template digest. The operator must inspect the live probe report before invoking the issuer; private readiness seed stays on the operator host and is separate from the forensic signing seed. The issuer can additionally accept a current forensics receipt and separate DFIR public keyring, independently verify that signature and grant the forensic signer slot's 0.10 weight. `local_mock` provenance proves local signer operation only, never WORM persistence. The signed report only claims slots that have an independently accepted proof and matching trust subject; unsupported HBONE and Go runtime slots remain absent. Metrics describe the most recent owner-pinned measurement, not a live Kubernetes API query; invalidate/update trust at rollout time before accepting new deployment state.

Cloudflare also has an independent proof kind, `cloudflare_pqc_tunnel_v1`. `scripts/probe-cloudflare-pqc.ps1` is an optional read-only local operator probe. It requires exactly one stable Ready connector, runtime image digest, strict `--post-quantum`, pinned QUIC transport, and HTTP 200 from `/ready` over a loopback-only port-forward; it binds cluster incarnation, Deployment/ReplicaSet/Pod identity and command hash before and after. It never reads the tunnel token or logs. The issuer verifies the source and workload manifest hashes, freshness, exact context and proof fields before granting the fixed 0.20 Cloudflare slot. This remains operator attestation and does not claim remote attestation. Ambient HBONE and Go runtime slots remain unsupported and score zero.
All HTTP JSON request bodies use strict UTF-8 and reject non-standard `NaN`/`Infinity` constants or numbers that overflow to non-finite floats; malformed JSON returns `400` before persistence or approval processing.

When replaying the same decision, the API reuses its saved server-generated expiry even if the client repeats its original body or omits `expires_at`; it never extends the approval TTL. After a containment transport error, an operator retry resumes the failed checkpoint node without replaying the approval interrupt. The containment MCP rechecks the live Pod UID and label and only applies the idempotent state transition when needed.

At startup, the orchestrator drains persisted `NEW` incidents in `(created_at, id)` pages, attempting each incident at most once per startup pass. A repeated deduplicated event also attempts pending processing. A per-process claim prevents concurrent webhook requests from running the same incident at once; the deployment must keep one Uvicorn worker. LangGraph state is inspected before recovery so an approval interrupt is recorded without collecting evidence again, while unfinished nodes resume from their checkpoint. A forensics transport failure preserves `NEW` and the forensics checkpoint for startup or deduplicated-webhook recovery; the graph does not automatically retry evidence capture side effects.

After the graph reaches its approval interrupt, the verified evidence, target resourceVersion, RCA, and `NEEDS_APPROVAL` status are committed together. This prevents a crash between separate evidence and RCA writes from leaving an unrecoverable intermediate incident state.

Both WORM adapters use content-addressed archive keys. The local adapter reuses an identical in-memory version. S3 writes use `If-None-Match: *`; after a lost successful response, the adapter reads the current version, verifies exact bytes and KMS key, extends COMPLIANCE retention when needed, and reuses that version. The evidence bucket denies `s3:DeleteObject` to prevent delete markers from masking a locked current version; version-specific deletion remains a separate action after retention. IRSA remains prefix-scoped and grants `GetObject` only for this read-after-conflict check. The local memory adapter is process-local and intentionally not restart-durable; a persisted receipt alone cannot restore its archive after `forensics-mcp` exits.

Kubernetes API read timeout, HTTP 429, and 5xx failures are returned from MCP as `RETRYABLE_TRANSPORT_ERROR`, then raised by the orchestrator as a checkpoint-retryable connection error. A containment JSON Patch timeout, HTTP 429, or 5xx is reported as `APPLY_OUTCOME_UNKNOWN`; an operator retry first reads the exact Pod UID and desired label, then either recognizes the committed state or retries the UID/resourceVersion-preconditioned patch. Authorization, missing Pod, stale UID/resourceVersion, and invalid response failures remain permanent and fail closed; raw Kubernetes response bodies are not forwarded.

The forensics MCP maps S3 throttling, request timeout, HTTP 429/5xx, and known botocore connection timeouts to the same typed retryable MCP status. IAM/access-denied and malformed receipt errors remain permanent; raw AWS error details are not returned to the orchestrator.

## Contract 8 — Local PQC deployment operator attestation

`scripts/probe-pqc-deployment.ps1` writes `quantumshield.pqc-deployment-evidence.v2` only after read-only Kubernetes queries bind a successful loopback TLS probe to one Ready NGINX Pod from the current Deployment revision. The wrapper requires an allowlisted local context, one Ready/available/updated Deployment replica, the Pod's current ReplicaSet/Deployment owner chain and matching `pod-template-hash`, matching NGINX image references across Deployment/ReplicaSet/Pod, a runtime `imageID` SHA-256 digest, and exactly one ready Service EndpointSlice target/address. It snapshots the Deployment UID/generation/template hash, ReplicaSet UID, Pod UID/IP, image ID/digest, restart count, Service UID/IP and EndpointSlice UID before and after the handshake and fails if any value changes. The temporary port-forward binds only to `127.0.0.1`; the wrapper requires kubectl's exact forwarding confirmation and a live kubectl process before and after the TLS probe, so an unrelated listener cannot satisfy readiness. If host OpenSSL 3.5+ is unavailable, it may run the already-cached local PQC image as a constrained Docker client, pinned to its immutable image ID and recorded in the receipt; this path does not pull/build. No Kubernetes resource is changed.

```json
{
  "schema": "quantumshield.pqc-deployment-evidence.v2",
  "scope": "local_deployment_operator_attestation",
  "status": "PASS",
  "source": "local_kubernetes_operator_probe",
  "context": "kind-quantumshield",
  "cluster_incarnation_uid": "Kubernetes kube-system namespace UID",
  "namespace": "pqc-edge",
  "deployment": "qshield-pqc-nginx",
  "service": "qshield-pqc-nginx",
  "pod_name": "string",
  "pod_uid": "Kubernetes UID",
  "pod_ip": "Pod IP",
  "deployment_uid": "Kubernetes UID",
  "deployment_generation": "integer",
  "deployment_template_sha256": "64 lowercase hex",
  "replica_set_uid": "Kubernetes UID",
  "pod_template_hash": "Deployment revision hash",
  "image_id": "runtime image reference",
  "image_digest": "sha256: plus 64 lowercase hex",
  "service_uid": "Kubernetes UID",
  "service_cluster_ip": "ClusterIP address",
  "endpoint_slice_uid": "Kubernetes UID",
  "endpoint_pod_uid": "same Pod UID",
  "runtime_deployment_verified": true,
  "operator_attestation": true,
  "tls_client_image_id": "null or sha256: plus 64 lowercase hex",
  "handshake": {
    "schema": "quantumshield.pqc-handshake-evidence.v2",
    "scope": "loopback_handshake_unbound",
    "status": "PASS",
    "protocol": "TLSv1.3",
    "hostname": "localhost",
    "certificate_chain_verified": true,
    "certificate_sha256": "64 lowercase hex",
    "hybrid_group": "X25519MLKEM768",
    "hybrid_output_sha256": "64 lowercase hex",
    "classical_group": "X25519",
    "classical_only_rejected": true,
    "classical_output_sha256": "64 lowercase hex",
    "client_image_id": "same immutable Docker image ID as tls_client_image_id, or null for host OpenSSL",
    "observed_at_utc": "RFC3339 UTC"
  },
  "probe_script_sha256": "64 lowercase hex",
  "deployment_wrapper_sha256": "64 lowercase hex",
  "workload_manifest_sha256": "64 lowercase hex",
  "observed_at_utc": "RFC3339 UTC"
}
```

The deployment probe report remains unsigned and self-attested by the operator process; the issuer signs a separate report only after the operator reviews it. Its scope is this NGINX Pod and direct TLS endpoint only, so it does not prove Ambient HBONE, Cloudflare Tunnel, or another service hop. The wrapper writes outside the repository, refuses existing destinations and reparse-point paths, and uses an atomic create. The signed readiness report is not merged into `system-cbom.json`; `/metrics` verifies it against independent trust config and can grant Cloudflare, NGINX and independently verified forensic signer slots. `scripts/probe-mcp-forensics-capture.ps1 -Context kind-quantumshield -ReceiptOutput <new-file>` exports only bounded receipt metadata and hashes from a disposable canary; its `local_mock` provenance is not WORM evidence.

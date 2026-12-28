# DeepSeek local và GitHub CI read-only cho QuantumShield

Ngày rà soát: 28/12/2026

Tài liệu này mô tả phần AI Agent đã được tích hợp ở mức mã nguồn, ranh giới an toàn và bằng chứng kiểm thử. Local DeepSeek API smoke/walkthrough trên dữ liệu synthetic đã báo thành công; bằng chứng đó không chứng minh provider đang chạy trên EKS.

## 1. Trạng thái triển khai

| Hạng mục | Trạng thái | Bằng chứng hiện có |
|---|---|---|
| DeepSeek API client | Đã implement, mặc định tắt | `qshield/llm.py`, fixture test |
| Cho phép AI chỉ với synthetic replay | Đã implement ở runtime | Unit test xác nhận native Falco event không gọi LLM |
| Đầu vào gửi cho DeepSeek | Chỉ aggregate đã giới hạn | DTO `SafeIncidentContext` và fixture xác nhận không có định danh/sự kiện thô |
| Quyền quyết định | Severity và hành động vẫn do logic local quyết định | AI chỉ trả summary, findings, uncertainty; không có tool call |
| Fallback | Đã implement | Lỗi nhà cung cấp/schema trả về local fallback không lộ lỗi nội bộ |
| GitHub Actions lookup | Đã implement theo full commit SHA, read-only, repo cố định | Fixture test cho response, SHA, URL và trạng thái workflow |
| GitHub MCP egress trên overlay AWS | Được đưa vào renderer | Renderer fixture dùng IP giả, render Kustomize thành công |
| Demo agent local | Đã có walkthrough dùng LangGraph thật và MCP fixture giả lập | `scripts/demo-qshield-agent-local.ps1`; không gọi AWS/Kubernetes |
| DeepSeek local | Đã chạy trên synthetic aggregate | Walkthrough báo `analysis_source=deepseek`; lịch sử test ghi bốn request nhỏ tới provider, có thể phát sinh phí |
| Synthetic replay qua các MCP service đang chạy | Chưa nghiệm thu | Demo local dùng MCP fixture trong bộ nhớ, chưa kiểm tra MCP Streamable HTTP đang chạy |
| DeepSeek trên EKS | Chưa cấu hình/nghiệm thu | AWS overlay giữ replay tổng hợp tắt và không khai báo LLM mode/key; Argo Healthy không thay cho kiểm tra Pod imageID hoặc provider config |

## 2. Hiểu nhanh: đây là agent xử lý sự cố, không phải chatbot

Hãy hình dung Falco là chuông báo cháy, QuantumShield Agent là người trực chạy checklist, LangGraph là runbook ghi bước hiện tại, còn MCP là các đầu nối tới công cụ chuyên môn. Khi chuông báo, agent bắt đầu checklist; operator không cần mở một cuộc chat hay viết prompt để khởi động việc điều tra.

**Ví dụ dễ hình dung:** Falco báo tiến trình lạ trong Pod thanh toán. Orchestrator nhận cảnh báo, tạo incident, rồi LangGraph lần lượt yêu cầu forensics MCP thu evidence, Kubernetes MCP xác nhận đúng Pod, Trivy MCP đọc kết quả scan image. Logic của QuantumShield tự tính mức độ và hành động đề xuất. Cuối workflow, dashboard hiển thị bằng chứng và dừng ở cổng duyệt. Operator chọn approve hoặc reject; DeepSeek không thể bấm thay operator.

LLM là phần tùy chọn để diễn đạt aggregate đã được lọc thành lời giải thích dễ đọc. Nó không phải bộ điều phối, không có danh sách MCP để tự gọi, và không nắm quyền sửa cluster. Trong phiên bản hiện tại, DeepSeek chỉ được phép chạy trên synthetic replay khi bật rõ ràng; sự kiện Falco thật tiếp tục dùng đánh giá deterministic local.

| Thành phần | Nói đơn giản | Vai trò trong QuantumShield |
|---|---|---|
| Thành phần | Ví dụ đời thường | Vai trò trong QuantumShield |
|---|---|---|
| AI Agent | Người trực xử lý một phiếu cảnh báo | Ghép logic local, LangGraph, MCP và tùy chọn LLM thành quy trình có kiểm soát |
| LangGraph | Runbook có đánh dấu đang ở bước nào | Chạy node theo thứ tự, lưu checkpoint, tạm dừng xin duyệt và tiếp tục sau quyết định |
| MCP | Đầu nối có danh sách thao tác được phép | Gọi Kubernetes, forensics, Trivy, containment hoặc GitHub qua tool contract cụ thể |
| LLM / DeepSeek | Người viết phần giải thích cho phiếu | Tóm tắt aggregate synthetic replay; không tự chọn tool hay quyết định hành động |
| Dashboard `/ui` | Bàn xử lý phiếu cho operator | Tải incident, xem RCA/evidence, tra CI theo SHA và gửi quyết định approve/reject |

Agent không chờ người dùng nhập câu hỏi tự do như chatbot. Sự kiện Falco hoặc replay là trigger. Sau đó code gọi các MCP tường minh; model không tự quyết định tool nào cần gọi. LangGraph là bộ điều phối quy trình, không phải một model khác. Operator tương tác ở cuối luồng để xem kết quả và duyệt hoặc từ chối containment.

### So sánh ba hướng thiết kế

| Hướng | Cách chạy | Nhận xét |
|---|---|---|
| A — deterministic-only | Quy tắc local điều tra, tính severity và đề xuất hành động; không gọi LLM. | Fallback ít phụ thuộc, nhưng không có phần giải thích bằng ngôn ngữ tự nhiên từ model. |
| B — agent theo sự kiện + LLM advisory (**được chọn**) | LangGraph điều phối; MCP cung cấp dữ liệu/capability; DeepSeek chỉ viết narrative từ aggregate an toàn của synthetic replay; operator duyệt containment. | Khớp mục tiêu DevSecOps và giữ quyền hành động ở logic local cùng con người. |
| C — chatbot/LLM tự chọn tool | Operator nhập prompt tự do; model đề nghị hoặc gọi tool theo hội thoại. | Không phải luồng hiện có; tăng bề mặt prompt injection và quyền tool. Nếu cần sau này, chỉ nên làm copilot đọc dữ liệu, không có quyền approve/isolate/release. |

Đây là so sánh kiến trúc và ranh giới an toàn, không phải benchmark chất lượng model. Local provider smoke đã chạy trên dữ liệu tổng hợp; chưa có đánh giá chất lượng, độ ổn định hoặc chi phí ở quy mô sử dụng.

### Một lượt xử lý diễn ra như thế nào

1. API nhận cảnh báo Falco đã xác thực, hoặc nhận replay tổng hợp nếu route replay được bật và request có operator token.
2. API kiểm tra event/Pod target rồi ghi incident vào repository.
3. LangGraph node `triage` chuẩn hóa incident và target.
4. Node `forensics` gọi `forensics-mcp` để thu thập, ký và xác minh evidence.
5. Node `investigation` gọi `k8s-mcp` để xác nhận đúng Pod UID/resourceVersion và image digest; gọi `trivy-mcp` để đọc scan đúng digest; logic local tính severity/action.
6. Chỉ với synthetic replay và đủ cờ opt-in, DeepSeek nhận aggregate counts rồi trả lời advisory summary/findings/uncertainty.
7. Graph dừng ở `approval`. Operator xem evidence/RCA rồi approve hoặc reject. Graph lưu checkpoint theo incident ID trong SQLite và có thể resume sau quyết định.
8. Nếu approve, agent gọi `containment-mcp` để áp dụng cách ly. Gỡ cách ly là hành động riêng cần kiểm tra trạng thái và approval riêng.

### Operator thao tác ra sao

1. Với môi trường đã triển khai, mở dashboard orchestrator `/ui` và nhập mã xác thực operator. Dashboard này không phải frontend cửa hàng ở NodePort `30443`.
2. Bấm **Tải sự cố**. Nếu có incident đang chờ duyệt, xem trạng thái, evidence, RCA deterministic và nguồn phân tích.
3. Nếu `analysis_source=deepseek`, chỉ phần `ai_summary`, `ai_findings` và `ai_uncertainty` do model viết; nếu là `deterministic_local`, incident không gọi LLM; nếu `local_fallback`, lỗi provider không làm mất đánh giá local.
4. Chọn **Duyệt cô lập** hoặc **Từ chối**. Duyệt mới cho phép containment MCP thực thi; từ chối kết thúc nhánh mà không cô lập.
5. Kiểm tra trạng thái xác minh riêng. `APPLIED_UNVERIFIED` có nghĩa lệnh đã được gửi nhưng chưa chứng minh network isolation; chỉ `ISOLATED_VERIFIED` sau probe hợp lệ mới là trạng thái cô lập đã xác minh.

Operator gần đây gửi trạng thái Argo bốn Application `Synced/Healthy`, nhưng chưa gửi read-back Pod `imageID` của orchestrator trong lần rà soát này. Vì vậy chưa kết luận image đang chạy có chứa toàn bộ code local mới. Walkthrough ở mục 5 chạy LangGraph thật nhưng MCP hạ tầng là fixture.

```mermaid
flowchart TD
    E[Falco event hoặc replay tổng hợp] --> API[API xác thực, chuẩn hóa, lưu incident]
    API --> T[LangGraph: triage]
    T --> F[forensics: forensics-mcp ký và xác minh evidence]
    F --> I[investigation: k8s-mcp + trivy-mcp + logic local]
    I --> G{Synthetic replay và LLM opt-in?}
    G -- Không --> H[Giữ RCA deterministic]
    G -- Có --> DS[DeepSeek nhận aggregate, trả narrative advisory]
    DS --> H
    H --> A[LangGraph interrupt: chờ operator]
    A -- Reject --> R[Incident bị từ chối; không cô lập]
    A -- Approve --> C[containment-mcp: áp dụng cách ly]
    C --> V[APPLIED_UNVERIFIED]
    V --> M[github-mcp remediation preview: mock]
    V -. probe riêng ngoài graph .-> P[Chỉ probe hợp lệ mới chứng minh ISOLATED_VERIFIED]
```

Trong code hiện tại, node `verification` của LangGraph trả `APPLIED_UNVERIFIED`; nó **không** tự chứng minh CNI đã chặn network. `ISOLATED_VERIFIED` cần probe/attestation khớp incident qua endpoint isolation-verification và kiểm tra bổ sung bằng `k8s-mcp`. Tương tự, `preview_remediation_pr` là preview mock, không mở Pull Request thật.

### MCP nào làm việc gì

| MCP server | Tool được orchestrator gọi | Tác dụng |
|---|---|---|
| `forensics-mcp` | `capture_and_sign_pod_forensics`, `verify_forensic_evidence` | Tạo và kiểm tra evidence có chữ ký/provenance |
| `k8s-mcp` | `inspect_pod`, `verify_isolation_target` | Đọc Pod đúng UID/resourceVersion, image digest và kiểm tra trạng thái isolation |
| `trivy-mcp` | `read_image_scan` | Đọc báo cáo scan gắn với image digest cụ thể |
| `containment-mcp` | `isolate_pod_network`, `release_pod_isolation` | Thực hiện thay đổi có HMAC và quyết định đã được ràng buộc với target/evidence |
| `github-mcp` | `preview_remediation_pr`, `read_commit_ci_runs` | Preview PR giả lập; đọc CI theo commit SHA, không sửa GitHub |

Các MCP chạy thành service riêng, có bearer authentication. Orchestrator gọi chúng qua MCP Streamable HTTP. `LangGraph` lưu state/checkpoint; MCP không phải LLM và cũng không tự chạy chuỗi workflow.

### Người vận hành xem và dùng ở đâu

Theo manifest, service `ai-agent-orchestrator:8080` là ClusterIP, không phải public NodePort. NodePort `30443` của QuantumShield hiện phục vụ frontend cửa hàng; đó không phải màn hình AI Agent. Có thể mở dashboard orchestrator qua port-forward cục bộ:

```powershell
$ctx = 'quantumshield-eks-quantumshield'
$env:KUBECONFIG = Join-Path $env:LOCALAPPDATA 'Temp\quantumshield-kubeconfig'
kubectl --context $ctx -n security-ops port-forward svc/ai-agent-orchestrator 18080:8080
```

Trong khi lệnh vẫn chạy, mở `http://127.0.0.1:18080/ui` cho incident/HITL hoặc `http://127.0.0.1:18080/devsecops` cho dashboard DevSecOps. Trang `/ui` cần operator token khi đọc incident/ra quyết định. Không đưa token vào ảnh/video.

Dashboard `/ui` giải thích luồng agent ngay trên trang và hiển thị khung **Kết quả điều tra: AI hỗ trợ, con người quyết định** cho từng incident. Khung này tách nhận định/mức độ/hành động do logic local tính khỏi lời giải thích DeepSeek, đồng thời nêu nguồn phân tích (`deterministic_local`, `deepseek` hoặc `local_fallback`), phát hiện và điểm chưa chắc chắn. Nếu không có `ai_summary`, trang nói rõ incident đó không có lời giải thích từ LLM. Nội dung model được đưa vào DOM dưới dạng text, không render như HTML.

Khi RCA của một incident có narrative, trường cần xem là `rca.analysis_source`, `rca.analysis_model`, `rca.ai_summary`, `rca.ai_findings`, `rca.ai_uncertainty`. Giá trị `deterministic_local` nghĩa là không dùng model; `deepseek` nghĩa là narrative gọi DeepSeek; `local_fallback` nghĩa là request bị thiếu cấu hình/lỗi và local assessment được giữ lại.

**Ranh giới quan trọng:** manifest AWS giữ `QS_ALLOW_SYNTHETIC_REPLAY=false` và chưa khai báo cấu hình DeepSeek. Vì vậy dashboard trong EKS không chứng minh DeepSeek đã chạy; bằng chứng provider hiện có chỉ thuộc local synthetic walkthrough. Muốn chứng minh trên EKS cần một thay đổi triển khai riêng, secret out-of-band, egress được giới hạn và một request synthetic được quan sát an toàn.

### Có nên biến sản phẩm thành chatbot?

Chưa cần. Chatbot sẽ là một bề mặt sản phẩm khác: operator nhập câu hỏi, model hội thoại và có thể xin gọi tool. Đó không phải luồng tự động xử lý alert đang có, đồng thời làm tăng rủi ro model hiểu sai lệnh vận hành. Với ý tưởng QuantumShield, demo agent theo event, evidence, RCA, HITL và trạng thái containment khớp hơn.

Nếu về sau cần hội thoại, nên thêm một **operator copilot** riêng chỉ để hỏi đáp trên dữ liệu đã được phép đọc. Không cho chatbot tự approve/release/isolate; các hành động vẫn đi qua contract, checkpoint và HITL hiện có.

## 3. Phần nào LLM làm và phần nào không

Điều kiện để runtime gọi DeepSeek đồng thời là:

1. `QS_LLM_MODE=deepseek`.
2. Event có provenance `synthetic_replay`.
3. `QS_LLM_ALLOW_SYNTHETIC_INCIDENTS=true`.
4. Có `DEEPSEEK_API_KEY` hợp lệ trong environment của tiến trình.

Chỉ khi đủ các điều kiện trên mới phát sinh request. Native Falco event, replay bị tắt, hoặc cấu hình mặc định đều không gọi provider. Nếu provider timeout, lỗi HTTP hoặc trả JSON sai schema, runtime giữ kết quả deterministic và ghi nguồn `local_fallback`.

### Dữ liệu gửi tới model

Request chỉ gồm version schema, phân loại alert cố định, trạng thái evidence đã xác minh, số item đã thu thập, số image scan, severity deterministic và tổng số vulnerability theo mức. Không đưa vào request: Falco output nguyên văn, Pod/namespace/UID, image digest, evidence receipt, approval token, dữ liệu người dùng hay API key. Không gửi dữ liệu từ workflow live Falco.

AI không được cung cấp tools hoặc quyền gọi MCP. AI không chọn severity, không quyết định isolate/release, không tạo PR và không sửa cluster. Operator và policy local tiếp tục kiểm soát các bước có tác động.

## 4. DeepSeek API và quản lý key

Client dùng HTTPS endpoint `https://api.deepseek.com/chat/completions`, model được khóa ở `deepseek-flash`, JSON mode, non-thinking mode, một response không streaming, timeout hữu hạn và giới hạn response. Response phải đúng JSON/schema; content lạ hoặc field thừa bị từ chối.

DeepSeek yêu cầu prompt nói rõ JSON khi sử dụng JSON mode và response vẫn cần được kiểm tra trước khi dùng. Tham khảo [DeepSeek JSON Output](https://api-docs.deepseek.com/guides/json_mode/) và [Chat Completions API](https://api-docs.deepseek.com/api/create-chat-completion/). Chi phí và model có thể đổi; xem [trang giá hiện tại của DeepSeek](https://api-docs.deepseek.com/quick_start/pricing/) trước khi chạy request.

### Cấu hình local

1. Tại `F:\microservices-demo`, kiểm tra `.env.example`. File này chỉ có tên biến và giá trị trống, không phải nơi điền key thật.
2. Nếu `.env` chưa có, tạo bản local từ mẫu. Nếu `.env` đã có, chỉ thêm hoặc cập nhật dòng `DEEPSEEK_API_KEY=...`; không thay cả file để tránh mất cấu hình local khác.
3. Giữ `.env` local, không đưa vào Git, issue, ảnh chụp, log, terminal recording hoặc nội dung chat. Không chạy lệnh kiểu `Get-Content .env` hay `echo $env:DEEPSEEK_API_KEY`.
4. Đọc code `scripts/test-deepseek-local.ps1` nếu muốn xác nhận hành vi: script chỉ lấy biến key, đặt biến tạm cho process con, không in key hoặc response provider, rồi khôi phục environment ban đầu. Ứng dụng orchestrator không tự nạp root `.env`; smoke script mới là thành phần đọc riêng dòng key.
5. Chỉ khi chấp nhận một request provider có thể tính phí, chạy:

   ```powershell
   Set-Location F:\microservices-demo
   .\scripts\test-deepseek-local.ps1
   ```

   Kết quả mong đợi là thông báo PASS/FAIL tổng quát. Smoke chọn `.venv` local nếu có; nếu không thì dùng `uv`.

Lệnh này chỉ xác nhận một request synthetic-safe và schema response. Nó **không** chạy workflow incident end-to-end, không chứng minh UI, không kiểm tra MCP đang chạy và không xác nhận deployment EKS.

## 5. Chạy walkthrough agent trên máy local

Walkthrough này giúp nhìn thấy từng vai trò mà không cần cluster, AWS credentials hay MCP server đang chạy. Nó gọi **LangGraph và `IncidentWorkflow.investigate` thật**, nhưng MCP được thay bằng fixture trong cùng tiến trình. Bản demo tạo receipt ML-DSA-65 và lưu evidence trong `InMemoryWormAdapter`; store này không cung cấp WORM retention thật. Kết quả containment luôn là `APPLIED_UNVERIFIED` vì không có Kubernetes/CNI thật để probe.

### 5.1 Chạy không gọi model

Ở PowerShell tại repo:

```powershell
Set-Location F:\microservices-demo
.\scripts\demo-qshield-agent-local.ps1
```

Script không đọc `.env`, không gửi request mạng. Nó đi qua các bước forensics, Kubernetes inspect và Trivy scan giả lập, rồi dừng ở checkpoint chờ bạn. Nhập `APPROVE` hoặc `REJECT`. Dù nhập approve, containment chỉ được fixture giả lập; không có Pod nào bị thay đổi. Kết quả phải ghi rõ `SIMULATED`, `local_mock` và `APPLIED_UNVERIFIED`.

### 5.2 Chạy một lượt có DeepSeek thật

Chỉ chạy nếu bạn đồng ý gửi **một request** tới DeepSeek; nhà cung cấp có thể tính phí:

```powershell
Set-Location F:\microservices-demo
.\scripts\demo-qshield-agent-local.ps1 -UseDeepSeek
```

Script lấy key từ biến `DEEPSEEK_API_KEY` trong process hoặc dòng cùng tên trong `.env`; key không được in ra. Nó bật riêng `QS_LLM_MODE=deepseek` và `QS_LLM_ALLOW_SYNTHETIC_INCIDENTS=true` trong tiến trình demo, rồi khôi phục biến môi trường sau khi chạy. Model chỉ nhận aggregate tổng hợp, không nhận Pod UID, event thô, key hay receipt. Nếu gọi thành công, dòng `Analysis source` sẽ là `deepseek`; nếu lỗi, local deterministic assessment vẫn được giữ và nguồn là `local_fallback`.

### 5.3 Cách đọc kết quả demo

1. `forensics-mcp/capture_and_sign_pod_forensics` tạo evidence fixture và chữ ký ML-DSA-65; `verify_forensic_evidence` xác minh chữ ký/nội dung fixture. Đây là bằng chứng cryptographic trong bộ nhớ, chưa phải S3 Object Lock.
2. `k8s-mcp/inspect_pod` và `trivy-mcp/read_image_scan` trả dữ liệu giả lập đã gắn với target/image digest demo. Chúng không gọi Kubernetes hay Trivy server.
3. Logic local quyết định severity và `isolate_pod`. Nếu bật DeepSeek, model chỉ viết `ai_summary`, `ai_findings`, `ai_uncertainty`.
4. LangGraph dừng trước `containment-mcp`. Bạn chọn approve/reject; model không thể thay quyết định operator.
5. Với approve, `containment-mcp` fixture kiểm tra HMAC demo rồi trả `APPLIED_UNVERIFIED`. Demo không tuyên bố cô lập mạng đã xảy ra. GitHub remediation chỉ trả preview `local_mock`, không tạo PR.

Walkthrough xác nhận một luồng LangGraph chạy tới HITL với MCP fixture; tùy chọn `-UseDeepSeek` đã gửi dữ liệu synthetic tới provider theo log kiểm thử. Nó **không** xác nhận MCP Streamable HTTP, Kubernetes, AWS S3 Object Lock, CNI, GitHub API hoặc DeepSeek trên EKS. Argo `Synced/Healthy` cũng không tự chứng minh Pod đang chạy digest mong muốn; cần đọc Pod `imageID` live và đối chiếu digest.

Không bật `POST /webhook/replay` trên EKS để thử LLM. Route đó chỉ mở khi `QS_ALLOW_SYNTHETIC_REPLAY=true` và yêu cầu operator bearer token; manifest AWS hiện giữ replay tắt.

## 6. GitHub Actions MCP read-only

Tool `read_commit_ci_runs` chỉ truy vấn repository `Tuananh165-art/QuantumShield`, yêu cầu full SHA 40 ký tự và dùng GitHub Actions REST API với filter `head_sha`. Response được giới hạn kích thước, kiểm tra SHA/run/status/URL và chỉ trả các trường cần cho dashboard. Tool không tạo workflow, không retry job, không merge PR và không sửa repository.

Trong dashboard `/ui`, phần **Xem CI theo commit SHA** nhận full commit SHA và hiển thị workflow run. API là `GET /api/ci/{commit_sha}` và cần operator bearer token. Muốn chứng minh live GitHub API, cần chạy service với GitHub MCP egress khả dụng; fixture test chỉ chứng minh xử lý response giả lập.

Repo hiện có thể truy cập GitHub qua proxy egress. `scripts/render-aws-deployment.ps1` lấy private IP từ Terraform output, ghi IP vào GitHub MCP `HTTPS_PROXY`, tạo NetworkPolicy chỉ cho DNS và TCP/3128 tới proxy `/32`, rồi render vào staging tree. Đây là thay đổi mã nguồn/renderer; cần publish source, render thành công và kiểm tra manifest trước khi cân nhắc đồng bộ Argo CD. Không đưa DeepSeek key vào policy hoặc manifest.

Tham khảo [GitHub REST API: workflow runs](https://docs.github.com/en/rest/actions/workflow-runs).

## 7. Vì sao chưa bật DeepSeek trên EKS

Overlay AWS hiện giữ replay synthetic tắt và không khai báo `QS_LLM_MODE`, `QS_LLM_ALLOW_SYNTHETIC_INCIDENTS` hoặc key. Proxy vừa bổ sung là proxy cho GitHub MCP; nó không phải egress approval cho DeepSeek. EKS chưa có secret management, egress allowlist/provider path, billing guard hay live smoke được nghiệm thu cho DeepSeek.

Trước pilot EKS cần hoàn thành local replay end-to-end, chọn nơi giữ secret phù hợp, thiết kế egress riêng chỉ cho endpoint provider, thêm kiểm soát chi phí/rate limit, review threat model và plan Kustomize. Chỉ triển khai sau khi có plan/manifest review độc lập; không commit key vào `.env.example`, Terraform variables, Kustomize, ArgoCD Secret YAML hoặc Git.

## 8. Kiểm thử và giới hạn bằng chứng

Đã chạy trong môi trường local:

- **24/24 focused tests passed** cho dashboard, LLM contract, runtime gate/fallback, LangGraph HITL, provider adapter, schema normalization/diagnostics và local walkthrough approve/reject. Các test automated dùng fixture.
- Đã chạy `scripts/demo-qshield-agent-local.ps1 -Decision Reject` và `-Decision Approve`; hai nhánh hoàn tất. Nhánh approve chỉ trả `APPLIED_UNVERIFIED` từ containment fixture giả lập.
- DeepSeek API smoke và `scripts/demo-qshield-agent-local.ps1 -UseDeepSeek -Decision Reject`: **passed** sau khi sửa hợp đồng JSON. Walkthrough ghi `analysis_source=deepseek`, operator `REJECTED`, containment `NOT_REQUESTED`. Trong quá trình chẩn đoán đã gửi bốn request nhỏ chỉ chứa aggregate synthetic fixture tới provider; provider có thể tính phí, hãy xem trang usage/billing của DeepSeek trước khi chạy lặp lại.
- PowerShell 5.1 parser, Python compile và `git diff --check`: **passed**.
- Full orchestrator suite: **passed, 5 skipped** khi chạy qua adapter tạm chỉ đổi cách tạo thư mục pytest để phù hợp ACL Windows; không thay assertion hoặc mã sản phẩm. Lệnh pytest mặc định trong môi trường này vẫn gặp `Access denied` do thư mục `tmp_path` mode `0700` không có ACL truy cập được. Vì vậy kết quả full suite có điều kiện môi trường rõ ràng.
- Build package: **passed**. `uv build --offline` tạo được sdist và wheel sau khi cấu hình sdist chỉ lấy source/demo/tests/metadata cần thiết, tránh đi vào `.uv-cache` local. Đã kiểm tra artifact không chứa `.env`, `.uv-cache` hoặc pytest temp files.
- AWS overlay contract test: **passed**.
- Renderer fixture với Terraform/AWS mock, Kustomize render và failure cleanup: **passed**. Test dùng account/IP/digest giả lập; không gọi AWS thật.

Giới hạn còn lại:

- Local DeepSeek đã được kiểm tra, nhưng **MCP trong walkthrough vẫn là fixture trong bộ nhớ**, không phải các MCP Streamable HTTP service đang chạy.
- Không gọi GitHub Actions API thật trong test này.
- Không publish image, chạy Terraform apply, đổi AWS security group, deploy Kubernetes, refresh/sync Argo CD hoặc kiểm tra NodePort.
- Không chứng minh DeepSeek được bật hoặc hoạt động trên EKS; overlay vẫn tắt synthetic replay và chưa có secret/egress provider đã triển khai.

## 9. Tệp thay đổi chính

- `src/ai-agent-orchestrator/qshield/llm.py`: settings, DTO an toàn, DeepSeek client, schema validation và metrics nguồn.
- `src/ai-agent-orchestrator/demo/agent_walkthrough.py`, `scripts/demo-qshield-agent-local.ps1`: walkthrough LangGraph local với MCP giả lập, tùy chọn một request DeepSeek; module demo nằm ngoài package production.
- `src/ai-agent-orchestrator/qshield/runtime.py`, `contracts.py`, `graph.py`: điều kiện synthetic-only và trường advisory.
- `src/ai-agent-orchestrator/qshield/mcp/github_server.py`, `api.py`: GitHub CI read-only MCP/API/dashboard.
- `.env.example`, `scripts/test-deepseek-local.ps1`, `src/ai-agent-orchestrator/qshield/deepseek_smoke.py`: mẫu cấu hình và smoke local không in key/response.
- `scripts/render-aws-deployment.ps1`, `scripts/templates/github-mcp-egress-proxy.yaml`, `scripts/test-render-aws-deployment.ps1`, `kustomize/overlays/aws/kustomization.yaml`: renderer và proxy egress cho GitHub MCP.
- `src/ai-agent-orchestrator/tests/test_llm.py`, `test_local_demo.py` cùng test API/runtime/provider: fixture kiểm tra policy, approve/reject, dữ liệu gửi model và giới hạn hành động.

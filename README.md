<!-- <p align="center">
<img src="/src/frontend/static/icons/Hipster_HeroLogoMaroon.svg" width="300" alt="Online Boutique" />
</p> -->
![Continuous Integration](https://github.com/GoogleCloudPlatform/microservices-demo/workflows/Continuous%20Integration%20-%20Main/Release/badge.svg)

**Online Boutique** is a cloud-first microservices demo application.  The application is a
web-based e-commerce app where users can browse items, add them to the cart, and purchase them.

## QuantumShield deployment paths

QuantumShield extends this application with local CNI-enforced isolation, a separate AI security service, and an AWS/EKS infrastructure option. For the QuantumShield demo, start with the [local On-Prem setup guide](/docs/guides/02-onprem-setup-guide.md); it builds Boutique images from this repository and requires the dedicated kind/Cilium cluster. The [architecture, PQC, AI Agent, DevSecOps and AWS runbook](/docs/guides/07-quantumshield-architecture-and-aws-runbook.md) explains what is implemented, what is runtime-proven and the remaining AWS/PQC gates. For AWS operator commands, use the [Terraform deployment guide](/docs/guides/03-aws-terraform-deploy-guide.md) and [manual handover checklist](/docs/guides/06-manual-handover-and-deploy-checklist.md). Local CNI packet acceptance has passed; AWS Terraform, ECR publish, Argo sync and cloud runtime acceptance remain unperformed. Do not use the upstream GKE quickstart below for a QuantumShield deployment.

Google uses this application to demonstrate how developers can modernize enterprise applications using Google Cloud products, including: [Google Kubernetes Engine (GKE)](https://cloud.google.com/kubernetes-engine), [Cloud Service Mesh (CSM)](https://cloud.google.com/service-mesh), [gRPC](https://grpc.io/), [Cloud Operations](https://cloud.google.com/products/operations), [Spanner](https://cloud.google.com/spanner), [Memorystore](https://cloud.google.com/memorystore), [AlloyDB](https://cloud.google.com/alloydb), and [Gemini](https://ai.google.dev/). This application works on any Kubernetes cluster.

If you’re using this demo, please **★Star** this repository to show your interest!

**Note to Googlers:** Please fill out the form at [go/microservices-demo](http://go/microservices-demo).

## Architecture

**Online Boutique** is composed of 11 microservices written in different
languages that talk to each other over gRPC.

[![Architecture of
microservices](/docs/img/architecture-diagram.png)](/docs/img/architecture-diagram.png)

Find **Protocol Buffers Descriptions** at the [`./protos` directory](/protos).

| Service                                              | Language      | Description                                                                                                                       |
| ---------------------------------------------------- | ------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| [frontend](/src/frontend)                           | Go            | Exposes an HTTP server to serve the website. Does not require signup/login and generates session IDs for all users automatically. |
| [cartservice](/src/cartservice)                     | C#            | Stores the items in the user's shopping cart in Redis and retrieves it.                                                           |
| [productcatalogservice](/src/productcatalogservice) | Go            | Provides the list of products from a JSON file and ability to search products and get individual products.                        |
| [currencyservice](/src/currencyservice)             | Node.js       | Converts one money amount to another currency. Uses real values fetched from European Central Bank. It's the highest QPS service. |
| [paymentservice](/src/paymentservice)               | Node.js       | Charges the given credit card info (mock) with the given amount and returns a transaction ID.                                     |
| [shippingservice](/src/shippingservice)             | Go            | Gives shipping cost estimates based on the shopping cart. Ships items to the given address (mock)                                 |
| [emailservice](/src/emailservice)                   | Python        | Sends users an order confirmation email (mock).                                                                                   |
| [checkoutservice](/src/checkoutservice)             | Go            | Retrieves user cart, prepares order and orchestrates the payment, shipping and the email notification.                            |
| [recommendationservice](/src/recommendationservice) | Python        | Recommends other products based on what's given in the cart.                                                                      |
| [adservice](/src/adservice)                         | Java          | Provides text ads based on given context words.                                                                                   |
| [loadgenerator](/src/loadgenerator)                 | Python/Locust | Continuously sends requests imitating realistic user shopping flows to the frontend.                                              |

## Screenshots

| Home Page                                                                                                         | Checkout Screen                                                                                                    |
| ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| [![Screenshot of store homepage](/docs/img/online-boutique-frontend-1.png)](/docs/img/online-boutique-frontend-1.png) | [![Screenshot of checkout screen](/docs/img/online-boutique-frontend-2.png)](/docs/img/online-boutique-frontend-2.png) |

## Upstream Quickstart (GKE; not for QuantumShield)

1. Ensure you have the following requirements:
   - [Google Cloud project](https://cloud.google.com/resource-manager/docs/creating-managing-projects#creating_a_project).
   - Shell environment with `gcloud`, `git`, and `kubectl`.

2. Clone the latest major version.

   ```sh
   git clone --depth 1 --branch v0 https://github.com/GoogleCloudPlatform/microservices-demo.git
   cd microservices-demo/
   ```

   The `--depth 1` argument skips downloading git history.

3. Set the Google Cloud project and region and ensure the Google Kubernetes Engine API is enabled.

   ```sh
   export PROJECT_ID=<PROJECT_ID>
   export REGION=us-central1
   gcloud services enable container.googleapis.com \
     --project=${PROJECT_ID}
   ```

   Substitute `<PROJECT_ID>` with the ID of your Google Cloud project.

4. Create a GKE cluster and get the credentials for it.

   ```sh
   gcloud container clusters create-auto online-boutique \
     --project=${PROJECT_ID} --region=${REGION} \
     --labels dev-tutorial=online-boutique
   ```

   Creating the cluster may take a few minutes.

5. Deploy Online Boutique to the cluster.

   ```sh
   kubectl apply -f ./release/kubernetes-manifests.yaml
   ```

6. Wait for the pods to be ready.

   ```sh
   kubectl get pods
   ```

   After a few minutes, you should see the Pods in a `Running` state:

   ```
   NAME                                     READY   STATUS    RESTARTS   AGE
   adservice-76bdd69666-ckc5j               1/1     Running   0          2m58s
   cartservice-66d497c6b7-dp5jr             1/1     Running   0          2m59s
   checkoutservice-666c784bd6-4jd22         1/1     Running   0          3m1s
   currencyservice-5d5d496984-4jmd7         1/1     Running   0          2m59s
   emailservice-667457d9d6-75jcq            1/1     Running   0          3m2s
   frontend-6b8d69b9fb-wjqdg                1/1     Running   0          3m1s
   loadgenerator-665b5cd444-gwqdq           1/1     Running   0          3m
   paymentservice-68596d6dd6-bf6bv          1/1     Running   0          3m
   productcatalogservice-557d474574-888kr   1/1     Running   0          3m
   recommendationservice-69c56b74d4-7z8r5   1/1     Running   0          3m1s
   redis-cart-5f59546cdd-5jnqf              1/1     Running   0          2m58s
   shippingservice-6ccc89f8fd-v686r         1/1     Running   0          2m58s
   ```

7. Access the web frontend in a browser using the frontend's external IP.

   ```sh
   kubectl get service frontend-external | awk '{print $4}'
   ```

   Visit `http://EXTERNAL_IP` in a web browser to access your instance of Online Boutique.

8. Congrats! You've deployed the default Online Boutique. To deploy a different variation of Online Boutique (e.g., with Google Cloud Operations tracing, Istio, etc.), see [Deploy Online Boutique variations with Kustomize](#deploy-online-boutique-variations-with-kustomize).

9. Once you are done with it, delete the GKE cluster.

   ```sh
   gcloud container clusters delete online-boutique \
     --project=${PROJECT_ID} --region=${REGION}
   ```

   Deleting the cluster may take a few minutes.

## Additional deployment options

- **Terraform**: [See these instructions](/terraform) to learn how to deploy Online Boutique using [Terraform](https://www.terraform.io/intro).
- **Istio / Cloud Service Mesh**: [See these instructions](/kustomize/components/service-mesh-istio/README.md) to deploy Online Boutique alongside an Istio-backed service mesh.
- **Non-GKE clusters (Minikube, Kind, etc)**: See the [Development guide](/docs/development-guide.md) to learn how you can deploy Online Boutique on non-GKE clusters.
- **AI assistant using Gemini**: [See these instructions](/kustomize/components/shopping-assistant/README.md) to deploy a Gemini-powered AI assistant that suggests products to purchase based on an image.
- **And more**: The [`/kustomize` directory](/kustomize) contains instructions for customizing the deployment of Online Boutique with other variations.

## Documentation

- [Development](/docs/development-guide.md) to learn how to run and develop this app locally.

## Demos featuring Online Boutique

- [Security hardening of the OnlineBoutique sample apps with the Docker Hardened Images (DHI)](https://medium.com/google-cloud/security-hardening-of-the-onlineboutique-sample-apps-with-docker-hardened-images-dhi-ca1fad348343)
- [alpine, distroless or scratch?](https://medium.com/google-cloud/alpine-distroless-or-scratch-caac35250e0b)
- [Platform Engineering in action: Deploy the Online Boutique sample apps with Score and Humanitec](https://medium.com/p/d99101001e69)
- [The new Kubernetes Gateway API with Istio and Anthos Service Mesh (ASM)](https://medium.com/p/9d64c7009cd)
- [Use Azure Redis Cache with the Online Boutique sample on AKS](https://medium.com/p/981bd98b53f8)
- [Sail Sharp, 8 tips to optimize and secure your .NET containers for Kubernetes](https://medium.com/p/c68ba253844a)
- [Deploy multi-region application with Anthos and Google cloud Spanner](https://medium.com/google-cloud/a2ea3493ed0)
- [Use Google Cloud Memorystore (Redis) with the Online Boutique sample on GKE](https://medium.com/p/82f7879a900d)
- [Use Helm to simplify the deployment of Online Boutique, with a Service Mesh, GitOps, and more!](https://medium.com/p/246119e46d53)
- [How to reduce microservices complexity with Apigee and Anthos Service Mesh](https://cloud.google.com/blog/products/application-modernization/api-management-and-service-mesh-go-together)
- [gRPC health probes with Kubernetes 1.24+](https://medium.com/p/b5bd26253a4c)
- [Use Google Cloud Spanner with the Online Boutique sample](https://medium.com/p/f7248e077339)
- [Seamlessly encrypt traffic from any apps in your Mesh to Memorystore (redis)](https://medium.com/google-cloud/64b71969318d)
- [Strengthen your app's security with Cloud Service Mesh and Anthos Config Management](https://cloud.google.com/service-mesh/docs/strengthen-app-security)
- [From edge to mesh: Exposing service mesh applications through GKE Ingress](https://cloud.google.com/architecture/exposing-service-mesh-apps-through-gke-ingress)
- [Take the first step toward SRE with Cloud Operations Sandbox](https://cloud.google.com/blog/products/operations/on-the-road-to-sre-with-cloud-operations-sandbox)
- [Deploying the Online Boutique sample application on Cloud Service Mesh](https://cloud.google.com/service-mesh/docs/onlineboutique-install-kpt)
- [Anthos Service Mesh Workshop: Lab Guide](https://codelabs.developers.google.com/codelabs/anthos-service-mesh-workshop)
- [KubeCon EU 2019 - Reinventing Networking: A Deep Dive into Istio's Multicluster Gateways - Steve Dake, Independent](https://youtu.be/-t2BfT59zJA?t=982)
- Google Cloud Next'18 SF
  - [Day 1 Keynote](https://youtu.be/vJ9OaAqfxo4?t=2416) showing GKE On-Prem
  - [Day 3 Keynote](https://youtu.be/JQPOPV_VH5w?t=815) showing Stackdriver
    APM (Tracing, Code Search, Profiler, Google Cloud Build)
  - [Introduction to Service Management with Istio](https://www.youtube.com/watch?v=wCJrdKdD6UM&feature=youtu.be&t=586)
- [Google Cloud Next'18 London – Keynote](https://youtu.be/nIq2pkNcfEI?t=3071)
  showing Stackdriver Incident Response Management
- [Microservices demo showcasing Go Micro](https://github.com/go-micro/demo)


---


# QuantumShield

Đề án phòng thủ microservices kháng lượng tử và tự động hóa DevSecOps cho Hackathon An ninh mạng Bảng A. Ứng dụng tham chiếu là Online Boutique của GoogleCloudPlatform. Giữ giấy phép và ghi công upstream.

## Bài toán

1. Thu thập dữ liệu mã hóa trước khi máy tính lượng tử đủ mạnh.
2. Thiếu SBOM, CBOM và xác minh nguồn gốc image.
3. Cấu hình Kubernetes có thể vượt qua CI/CD.
4. Cảnh báo rời rạc làm chậm điều tra và ứng cứu.
5. Pod ngắn hạn làm mất bằng chứng, còn log gửi LLM có thể chứa PII/chỉ dẫn không đáng tin.

## Vòng phòng thủ

```mermaid
flowchart LR
 A[Kiểm tra mã] --> B[Ký artifact và admission]
 B --> C[PQC và danh tính workload]
 C --> D[Phát hiện runtime]
 D --> E[Thu thập và xác minh DFIR]
 E --> F[Phân tích, duyệt, cô lập]
 F --> A
```

## Kiến trúc

Dùng `kustomize/base` với overlay `onprem` trên kind Kubernetes 1.35.0 và Cilium 1.20.5 để probe NetworkPolicy bằng packet thật; AWS overlay và GitOps hiện là handover scaffold. Local chỉ tắt adservice và loadgenerator, giữ recommendation service. Vertical slice mặc định dùng WORM adapter giả lập trong bộ nhớ; overlay opt-in `kustomize/overlays/onprem-minio` cấu hình MinIO Object Lock qua HTTPS nội bộ, còn AWS dùng S3 Object Lock/IRSA. Cả hai đường WORM thật chưa được nghiệm thu với storage server/tài khoản thật. Mục tiêu RAM 4.2–4.5 GB cần đo gồm control plane, mesh, agent và lưu trữ. Mã Terraform có hai lớp EKS/persistent, nhưng chưa chạy `apply`. Chủ dự án tự triển khai sau bàn giao.

Bốn service Go giữ minimum version của go.mod. Đồng bộ builder/toolchain và pin image non-root theo digest. NGINX OpenSSL `3.5+` `:8443` là endpoint PQC strict; hostname Cloudflare giữ tương thích. Falco có canary vô hại để smoke-test và rule theo dõi việc đọc marker honey-secret chỉ-đọc trong `paymentservice`. Replay đánh dấu `source=synthetic_replay`. Agent và năm MCP server chạy tách deployment; LangGraph dùng SQLite checkpoint trên PVC. Chỉ ghi `ISOLATED_VERIFIED` sau probe packet CNI thành công; bước đó chưa nghiệm thu.

CI sinh signer CBOM và `system-cbom.json`. Quantum Readiness phân bổ 80% cho Cloudflare, NGINX và Ambient HBONE; 20% cho bốn Go service và ML-DSA signer. Static config không nhận verified credit, và runtime score giữ 0 cho tới khi có probe/receipt thật gắn đúng hop. Dashboard chỉ báo cáo CBOM; nó không phải admission hay containment gate.

EKS Standard `$0.10/giờ` cộng một public IPv4 mỗi node `$0.005/giờ`: 2 node `$0.110/giờ`, 3 node `$0.115/giờ`, lần lượt `$2.20`/`$2.30` cho 20 giờ. Chưa gồm Spot, gp3, WORM, request, log, truyền tải, thuế. Không chốt tổng khi chưa tính giá hiện hành.

## Tài liệu

### Cây thư mục triển khai

```text
.
├── .github/workflows/         # PR-safe CI, 8-stage pipeline, PQC và CNI jobs
├── argocd/                    # App-of-Apps, apps và bootstrap policy
├── docs/
│   ├── guides/                # Setup, vận hành, AWS và demo
│   ├── specs/                 # ADR, architecture, security và interface contracts
│   └── releasing/
├── helm-chart/                # Online Boutique Helm chart
├── kustomize/
│   ├── base/                  # Workload Boutique và payment honey marker
│   ├── components/            # PQC NGINX, Ambient, MinIO và Boutique options
│   ├── overlays/              # On-prem, AWS, security-ops và opt-in profiles
│   └── security/              # NetworkPolicy, Kyverno, Falco và monitoring
├── scripts/                   # Local image build, guarded kind bootstrap, probes, validation, AWS handover
├── security/                  # Semgrep, Nuclei, Falco và contract checks
├── src/                       # 11 service Boutique và ai-agent-orchestrator riêng
├── terraform/aws/
│   ├── 01-persistent/         # VPC, KMS, S3 Object Lock và OIDC foundation
│   └── 02-ephemeral-eks/      # EKS, Spot workers, add-ons và IRSA
├── PLAN.md                    # Sáu phase và acceptance gates
└── TASKS.md                   # WBS, progress ledger và validation boundaries
```

### Đặc tả

- [ADR-001–008](docs/specs/00-architecture-decision-records.md)
- [Kiến trúc và threat model](docs/specs/01-system-architecture-and-threat-model.md)
- [PQC, khóa và CBOM](docs/specs/02-pqc-cryptography-and-cbom-spec.md)
- [AWS, Terraform, FinOps và GitOps](docs/specs/03-aws-finops-terraform-and-gitops-spec.md)
- [Pipeline DevSecOps, admission và runtime](docs/specs/04-devsecops-8-stage-pipeline-and-policy-spec.md)
- [AI Agent, MCP và DFIR](docs/specs/05-ai-agent-mcp-and-dfir-spec.md)
- [Kiểm thử, xác minh và demo](docs/specs/06-testing-verification-and-demo-spec.md)
- [Giám sát AI Agent](docs/specs/06-ai-agent-observability.md)
- [Data và interface contracts](docs/specs/07-data-and-interface-contracts.md)

### Hướng dẫn

- [Credential và API key](docs/guides/01-credentials-and-api-keys.md)
- [On-Prem setup](docs/guides/02-onprem-setup-guide.md)
- [Terraform/AWS deploy handover](docs/guides/03-aws-terraform-deploy-guide.md)
- [FinOps start/stop playbook](docs/guides/04-finops-start-stop-playbook.md)
- [Hackathon demo và QA](docs/guides/05-hackathon-demo-and-qa-script.md)
- [Manual handover checklist](docs/guides/06-manual-handover-and-deploy-checklist.md)
- [QuantumShield architecture, PQC, AI Agent, DevSecOps và AWS runbook](docs/guides/07-quantumshield-architecture-and-aws-runbook.md)
- [Local acceptance checkpoint — 2026-12-13](docs/acceptance/2026-12-13-local-acceptance-checkpoint.md)

[Kế hoạch triển khai](PLAN.md) · [WBS và trạng thái công việc](TASKS.md) · [`.gitignore`](.gitignore)

Overlay on-prem mặc định giữ frontend private. MinIO Object Lock là opt-in tại `kustomize/overlays/onprem-minio`; operator phải cung cấp endpoint, TLS CA, credentials và bucket retention đã cấu hình. Connector Cloudflare hậu lượng tử là opt-in tại `kustomize/overlays/onprem-cloudflare`; AWS có đường riêng `kustomize/overlays/aws-cloudflare` với ECR mirror và worker egress UDP/7844 bật riêng qua Terraform. Cả hai cần tunnel token, Access policy và allowlist IP được đồng bộ theo tài liệu Cloudflare.

## Ranh giới

Cấm `terraform apply`, `destroy`, `import`, AWS mutation, cloud apply và `git push` tự động. Tắt workflow GKE upstream trước CI fork. Ghi bằng chứng local, replay, mock hoặc manual. Kiểm tra tĩnh dùng `PASS/FAIL/SKIP/BLOCKED`; runtime dùng `EVIDENCE_VERIFIED/APPLIED_UNVERIFIED/ISOLATED_VERIFIED`.

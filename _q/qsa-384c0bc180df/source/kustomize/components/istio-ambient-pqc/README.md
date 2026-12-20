# Optional Istio Ambient PQC pilot

This pilot is layered on the local QuantumShield stack and enrolls only the isolated `pqc-edge` namespace plus the single `ai-agent-orchestrator` Pod. The orchestrator needs Ambient enrollment to present the SPIFFE principal allowed by the edge `AuthorizationPolicy`; the other security-ops MCP Pods remain outside the mesh. It sets strict mesh mTLS and restricts the TLS endpoint to that principal. Istio 1.32.1's `COMPLIANCE_POLICY=pqc` is experimental; on successful mesh mTLS it requires TLS 1.3 and `X25519MLKEM768` without classical fallback. This does not change Ambient workload certificate keys: the current ztunnel workload certificate uses P-256, and Istio does not yet support ML-DSA workload certificate signatures. The pilot therefore covers an experimental key-exchange policy only, not post-quantum identity signatures, a validated crypto module, or every traffic hop.

Use a disposable local cluster and a supported CNI. Adding Istio CNI changes node networking. Do not install this on GKE/EKS or a shared cluster from this guide. The guarded installer requires the dedicated `kind-quantumshield` context and Helm v4.3.3. It refuses to mutate the cluster if any paymentservice Pod is quarantined, has an unknown network state, or no active Running/Ready payment Pod is available. It checks that condition before every Helm release and the overlay apply.

```powershell
$context = 'kind-quantumshield'
& .\scripts\install-ambient-pqc.ps1 -Context $context
if ($LASTEXITCODE -ne 0) { throw 'Guarded Ambient PQC installation failed.' }
```

Build and load `kustomize/components/pqc-nginx/Dockerfile` and create `pqc-edge/qshield-pqc-tls` from a local TLS certificate/key before applying the overlay. The private key is a Kubernetes Secret and is never embedded in the image or ConfigMap. The [on-prem setup guide](../../../docs/guides/02-onprem-setup-guide.md) documents the Windows kind steps to generate the local demo certificate, apply the Secret, and verify the hybrid/classical handshake.

The policy is intentionally opt-in. This overlay re-applies the existing security-ops resources and labels only the orchestrator Pod for Ambient; other MCPs stay unenrolled. Applying it recreates the single orchestrator replica, so the local operator API is briefly unavailable. Confirm `istiod` and `ztunnel` report ready, then inspect `istioctl ztunnel-config workloads` and the negotiated group on actual HBONE traffic. Rendering this overlay does not prove Ambient redirection, SPIFFE enforcement, or PQC negotiation. Roll back by removing the optional overlay and disabling Ambient enrollment only after checking the live workload state.

For the separate NGINX TLS endpoint, use a second terminal:

```powershell
kubectl --context=$context -n pqc-edge port-forward --address 127.0.0.1 svc/qshield-pqc-nginx 8443:8443
# Run from the terminal where $gatewayCert points to the generated tls.crt:
.\scripts\probe-pqc-handshake.ps1 -Server localhost -Port 8443 -CaFile $gatewayCert
```

The probe is loopback-only and requires local OpenSSL 3.5+ plus the local CA certificate used by the gateway. It verifies the certificate chain and `localhost` hostname before accepting the hybrid handshake (`X25519MLKEM768`); a client restricted to classical `X25519` must fail.

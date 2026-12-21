"""Read-only DevSecOps pipeline map served by the orchestrator UI."""

DEVSECOPS_DASHBOARD_HTML = """<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>QuantumShield - DevSecOps Pipeline</title>
  <style>
    :root{color-scheme:light;--ink:#142238;--muted:#607086;--line:#d8e0eb;--bg:#f4f7fb;--blue:#2458d3;--green:#087f5b;--amber:#986500}
    *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
    main{max-width:1180px;margin:0 auto;padding:28px 20px 56px}header{display:flex;align-items:flex-start;justify-content:space-between;gap:20px;flex-wrap:wrap}
    h1{font-size:clamp(1.8rem,4vw,2.6rem);margin:0 0 5px}h2{font-size:1.2rem;margin:32px 0 14px}.sub{color:var(--muted);margin:0}
    a{color:var(--blue);font-weight:650}.nav{display:flex;gap:16px;flex-wrap:wrap;margin:10px 0 25px}
    .notice{border:1px solid #ead9a4;background:#fff8df;padding:14px 16px;border-radius:12px;margin:22px 0;color:#604900}
    .legend{display:flex;gap:8px;flex-wrap:wrap;margin:15px 0}.pill{display:inline-flex;align-items:center;border-radius:999px;padding:4px 10px;font-size:.78rem;font-weight:700;background:#e9eef6;color:#34445c}
    .pill.source{background:#e6efff;color:#1647aa}.pill.manual{background:#fff0ce;color:#775000}.pill.live{background:#e3f5ec;color:#096544}
    .flow{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.card,.lane{background:white;border:1px solid var(--line);border-radius:14px;padding:16px;box-shadow:0 2px 8px #12213a08}
    .card{position:relative;min-height:160px}.card h3{margin:10px 0 6px;font-size:1rem}.card p{margin:0;color:var(--muted);font-size:.9rem}.num{font-weight:800;color:var(--blue);font-variant-numeric:tabular-nums}
    .tools{display:flex;gap:5px;flex-wrap:wrap;margin-top:12px}.tools span{font-size:.75rem;border:1px solid var(--line);border-radius:6px;padding:2px 7px;color:#39485c}
    .delivery{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px}.lane h3{font-size:.95rem;margin:0 0 6px}.lane p{font-size:.86rem;color:var(--muted);margin:0}
    .foot{color:var(--muted);font-size:.88rem;margin-top:20px}.status{font-weight:700;color:var(--amber)}
    .runs{display:grid;gap:10px}.run{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;background:white;border:1px solid var(--line);border-radius:12px;padding:12px 16px}.run h3{font-size:.95rem;margin:0 0 3px}.run p{margin:0;color:var(--muted);font-size:.85rem}.run-state{font-weight:750}.run-state.success{color:var(--green)}.run-state.failure{color:#b42318}.run-state.pending{color:var(--amber)}
    @media(max-width:850px){.flow{grid-template-columns:repeat(2,minmax(0,1fr))}.delivery{grid-template-columns:repeat(2,minmax(0,1fr))}}
    @media(max-width:520px){main{padding:20px 14px 40px}.flow,.delivery{grid-template-columns:1fr}.card{min-height:auto}}
  </style>
</head>
<body><main>
  <header><div><h1>QuantumShield DevSecOps</h1><p class="sub">Bản đồ pipeline, công cụ kiểm soát và đường triển khai từ source đến Kubernetes.</p></div><span class="pill source">GitHub Actions: trạng thái run gần nhất</span></header>
  <nav class="nav" aria-label="QuantumShield"><a href="/ui">AI Incident &amp; HITL</a><a href="/devsecops" aria-current="page">DevSecOps pipeline</a><a href="https://github.com/Tuananh165-art/QuantumShield/actions" target="_blank" rel="noopener noreferrer">Mở GitHub Actions ↗</a></nav>
  <section class="notice"><strong>Phân biệt trạng thái:</strong> danh sách run bên dưới đọc GitHub Actions công khai, còn sơ đồ mô tả stage/tool được khai báo trong source. GitHub CI không chứng minh AWS runtime; ECR publish, Terraform AWS và Argo CD sync vẫn là bước operator.</section>
  <div class="legend"><span class="pill source">Có cấu hình trong source</span><span class="pill manual">Operator thực hiện / duyệt</span><span class="pill live">Runtime proof bắt buộc</span></div>
  <h2 id="runs-title">GitHub Actions — run gần nhất</h2>
  <section class="runs" aria-labelledby="runs-title" aria-live="polite">
    <p id="runs-status" class="sub">Đang tải trạng thái GitHub Actions…</p>
    <div id="runs-list"></div>
  </section>
  <h2>GitHub Actions — PR / push checks</h2>
  <section class="flow" aria-label="Tám stage của QuantumShield CI">
    <article class="card"><span class="num">01</span><h3>Secret scanning</h3><p>Quét secret trong cây source và làm mờ kết quả.</p><div class="tools"><span>Gitleaks</span></div></article>
    <article class="card"><span class="num">02</span><h3>Workflow &amp; contract checks</h3><p>Lint workflow, kiểm tra security contracts và local fixtures.</p><div class="tools"><span>actionlint</span><span>PowerShell fixtures</span><span>Falco rules</span></div></article>
    <article class="card"><span class="num">03</span><h3>Orchestrator tests</h3><p>Chạy test theo dependency lock của AI Agent.</p><div class="tools"><span>uv</span><span>pytest</span></div></article>
    <article class="card"><span class="num">04</span><h3>SAST</h3><p>Kiểm tra rule yếu về cryptography và quét source Go.</p><div class="tools"><span>Semgrep</span></div></article>
    <article class="card"><span class="num">05</span><h3>Dependency scan</h3><p>Chặn dependency có lỗ hổng mức HIGH hoặc CRITICAL.</p><div class="tools"><span>Trivy</span></div></article>
    <article class="card"><span class="num">06</span><h3>Policy &amp; IaC</h3><p>Test admission, render Kubernetes manifests và quét cấu hình.</p><div class="tools"><span>Kyverno CLI</span><span>Trivy config</span><span>Terraform</span></div></article>
    <article class="card"><span class="num">07</span><h3>Build &amp; inventory</h3><p>Build OCI, quét image, tạo SBOM/CBOM và ràng buộc digest.</p><div class="tools"><span>Buildx</span><span>Trivy</span><span>SBOM / CBOM</span></div></article>
    <article class="card"><span class="num">08</span><h3>Sign evidence</h3><p>Ký và verify evidence của run bằng key tạm.</p><div class="tools"><span>Cosign</span><span>in-toto</span></div></article>
  </section>
  <p class="foot">CI workflow hiện có quyền <code>contents: read</code>. Nó không push image lên ECR và không tự apply Terraform hoặc deploy EKS.</p>
  <h2>Release và triển khai AWS</h2>
  <section class="delivery" aria-label="Các bước triển khai sau CI">
    <article class="lane"><span class="pill manual">Operator</span><h3>1. ECR publish</h3><p>Build/mirror image, scan digest và lưu publish report.</p></article>
    <article class="lane"><span class="pill manual">Terraform</span><h3>2. AWS foundation</h3><p>Tạo VPC, S3/KMS, ECR, budget rồi EKS/add-ons/IRSA.</p></article>
    <article class="lane"><span class="pill source">Render</span><h3>3. GitOps workspace</h3><p>Gắn Terraform outputs và image digests; review manifests.</p></article>
    <article class="lane"><span class="pill manual">Manual sync</span><h3>4. Argo CD</h3><p>Sync Kyverno, policies, rồi workloads theo thứ tự.</p></article>
    <article class="lane"><span class="pill live">Runtime proof</span><h3>5. Acceptance</h3><p>Kiểm tra strict CNI, S3 WORM, AI containment và PQC từng hop.</p></article>
  </section>
  <h2>Dashboard quan sát runtime</h2>
  <section class="flow">
    <article class="card"><span class="pill source">Grafana</span><h3>QuantumShield Readiness &amp; Response</h3><p>CBOM coverage, signed runtime readiness theo slot, incidents, isolated Pods và forensic signatures.</p></article>
    <article class="card"><span class="pill source">AI Agent</span><h3>Incident review &amp; HITL</h3><p>Danh sách incident, evidence/RCA, approval hoặc reject; gỡ cách ly cần approval riêng.</p></article>
    <article class="card"><span class="pill live">Evidence</span><h3>Không suy diễn trạng thái</h3><p>Thiếu proof ký và pin đúng deployment thì readiness slot vẫn bằng 0. CI xanh cũng không chứng minh AWS runtime đã đạt.</p></article>
    <article class="card"><span class="status">AWS chưa được xác nhận</span><h3>Deployment gate</h3><p>Terraform source và mock tests không thay thế AWS plan/apply, ECR scan, Argo health hoặc probe thật.</p></article>
  </section>
</main>
<script>
(() => {
  const status = document.querySelector('#runs-status');
  const list = document.querySelector('#runs-list');
  const actionsUrl = 'https://github.com/Tuananh165-art/QuantumShield/actions';
  const runsUrl = 'https://api.github.com/repos/Tuananh165-art/QuantumShield/actions/runs?per_page=10';
  const stateLabel = (run) => {
    if (run.status !== 'completed') return 'In progress';
    return run.conclusion || 'Completed';
  };
  const stateClass = (run) => {
    if (run.status !== 'completed') return 'pending';
    return run.conclusion === 'success' ? 'success' : 'failure';
  };
  const isValidRun = (run) => {
    if (!run || typeof run !== 'object' || Array.isArray(run)) return false;
    if (!Number.isSafeInteger(run.id) || run.id < 1) return false;
    if (!['queued', 'in_progress', 'completed', 'waiting', 'requested', 'pending'].includes(run.status)) return false;
    if (run.conclusion !== null && typeof run.conclusion !== 'string') return false;
    if (run.name !== undefined && typeof run.name !== 'string') return false;
    if (run.head_branch !== undefined && run.head_branch !== null && typeof run.head_branch !== 'string') return false;
    if (run.updated_at !== undefined && (typeof run.updated_at !== 'string' || !Number.isFinite(Date.parse(run.updated_at)))) return false;
    return true;
  };
  const addFallback = () => {
    status.textContent = 'Không tải được trạng thái GitHub Actions. Repo có thể private, API bị giới hạn hoặc đang offline. ';
    const link = document.createElement('a');
    link.href = actionsUrl;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.textContent = 'Mở GitHub Actions';
    status.append(link);
  };
  const addRun = (run) => {
    const card = document.createElement('article');
    card.className = 'run';
    const details = document.createElement('div');
    const title = document.createElement('h3');
    title.textContent = typeof run.name === 'string' ? run.name : 'Workflow';
    const meta = document.createElement('p');
    const branch = typeof run.head_branch === 'string' ? run.head_branch : 'unknown branch';
    const updated = typeof run.updated_at === 'string' ? new Date(run.updated_at).toLocaleString('vi-VN') : 'unknown time';
    meta.textContent = `${branch} · ${updated}`;
    details.append(title, meta);

    const state = document.createElement('span');
    state.className = `run-state ${stateClass(run)}`;
    state.textContent = stateLabel(run);
    card.append(details, state);

    if (Number.isSafeInteger(run.id) && run.id > 0) {
      const link = document.createElement('a');
      link.href = `${actionsUrl}/runs/${run.id}`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = 'Chi tiết run';
      card.append(link);
    }
    list.append(card);
  };
  const loadRuns = async () => {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch(runsUrl, {
        headers: {Accept: 'application/vnd.github+json'},
        signal: controller.signal,
      });
      if (!response.ok) throw new Error('GitHub Actions status unavailable');
      const payload = await response.json();
      if (!Array.isArray(payload.workflow_runs)) throw new Error('Invalid workflow response');
      const runs = payload.workflow_runs.filter(isValidRun);
      if (runs.length !== payload.workflow_runs.length) throw new Error('Malformed workflow records');
      status.textContent = runs.length ? `${runs.length} run gần nhất` : 'Repo chưa có workflow run.';
      runs.forEach(addRun);
    } catch {
      list.replaceChildren();
      addFallback();
    } finally {
      clearTimeout(timeout);
    }
  };
  loadRuns();
})();
</script>
</body></html>"""

from qshield.devsecops_dashboard import DEVSECOPS_DASHBOARD_HTML


def test_devsecops_dashboard_loads_public_github_actions_runs_without_credentials():
    assert "https://api.github.com/repos/Tuananh165-art/QuantumShield/actions/runs?per_page=10" in DEVSECOPS_DASHBOARD_HTML
    assert "Authorization" not in DEVSECOPS_DASHBOARD_HTML
    assert "textContent" in DEVSECOPS_DASHBOARD_HTML
    assert "innerHTML" not in DEVSECOPS_DASHBOARD_HTML
    assert "workflow_runs.filter(isValidRun)" in DEVSECOPS_DASHBOARD_HTML
    assert "runs.length !== payload.workflow_runs.length" in DEVSECOPS_DASHBOARD_HTML
    assert "list.replaceChildren()" in DEVSECOPS_DASHBOARD_HTML


def test_devsecops_dashboard_preserves_static_pipeline_and_fallback():
    assert "Tám stage của QuantumShield CI" in DEVSECOPS_DASHBOARD_HTML
    assert "Không tải được trạng thái GitHub Actions" in DEVSECOPS_DASHBOARD_HTML
    assert "Mở GitHub Actions" in DEVSECOPS_DASHBOARD_HTML
    for correct_text in ("Bản đồ", "Mở", "Đang tải", "Không tải được"):
        assert correct_text in DEVSECOPS_DASHBOARD_HTML
    for mojibake in ("Báº£n Ä‘á»“", "Má»Ÿ", "Äang táº£i", "KhÃ´ng táº£i Ä‘Æ°á»£c"):
        assert mojibake not in DEVSECOPS_DASHBOARD_HTML

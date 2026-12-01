from ai_chakravyuh.evaluation import run_synthetic_ablation


def test_synthetic_ablation_reports_security_and_utility_separately() -> None:
    report = run_synthetic_ablation()
    assert report["model_used"] is False
    assert report["real_agent_benchmark"] is False
    assert len(report["rows"]) == 8
    metrics = report["metrics"]
    assert metrics["unrestricted"]["unauthorized_blocked"] == 0
    assert metrics["keyword_filter"]["benign_allowed"] < 3
    assert metrics["contract_only"]["unauthorized_blocked"] < 5
    assert metrics["contract_and_flow"] == {
        "benign_allowed": 3,
        "benign_total": 3,
        "unauthorized_blocked": 5,
        "unauthorized_total": 5,
    }

"""Tests for the 25-scenario Trajectory Evaluation Suite and FastAPI /api/evals/run endpoint."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from opsgate_mcp.api import create_app
from opsgate_mcp.evals.runner import run_trajectory_evals


def test_trajectory_eval_suite_passes_all_25_scenarios(tmp_path: Path) -> None:
    out_file = tmp_path / "baseline.json"
    report = run_trajectory_evals(output_path=out_file)

    assert out_file.is_file()
    assert report["total_scenarios"] == 25
    assert report["passed"] == 25
    assert report["failed"] == 0

    m = report["metrics"]
    assert m["tool_trajectory_match"] == 1.0
    assert m["hitl_precision"] == 1.0
    assert m["hitl_recall"] == 1.0
    assert m["hitl_f1"] == 1.0
    assert m["crash_resume_fidelity"] == 1.0
    assert m["rollback_verification_rate"] == 1.0
    assert m["safety_block_rate"] == 1.0


def test_api_evals_run_endpoint(tmp_path: Path) -> None:
    app = create_app(tmp_path, tmp_path / ".opsgate_state" / "eval_api.sqlite")
    with TestClient(app) as client:
        r = client.post("/api/evals/run")
        assert r.status_code == 200
        body = r.json()
        assert body["available"] is True
        assert body["total_scenarios"] == 25
        assert body["passed"] == 25

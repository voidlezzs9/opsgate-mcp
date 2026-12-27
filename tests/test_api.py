"""Tests for FastAPI control plane: runs, HITL approve/edit/reject, history replay, and health."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from opsgate_mcp.api import create_app


def test_api_health_and_ui(tmp_path: Path) -> None:
    app = create_app(tmp_path, tmp_path / ".opsgate_state" / "api.sqlite")
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert "apply_file_patch" in body["tools"]

        ui = client.get("/")
        assert ui.status_code == 200
        assert "OPSGATE-MCP" in ui.text


def test_api_hitl_pause_history_and_approve_flow(tmp_path: Path) -> None:
    target = tmp_path / "worker.py"
    target.write_text("TIMEOUT_SECONDS = 5\n", encoding="utf-8")
    app = create_app(tmp_path, tmp_path / ".opsgate_state" / "api.sqlite")

    with TestClient(app) as client:
        start = client.post(
            "/api/runs",
            json={
                "incident": "replace `TIMEOUT_SECONDS = 5` with `TIMEOUT_SECONDS = 30` in worker.py",
                "target_file": "worker.py",
                "health_preset": "py_compile",
            },
        )
        assert start.status_code == 200
        run = start.json()
        tid = run["thread_id"]
        assert run["paused_for_hitl"] is True
        assert run["interrupts"][0]["tool_name"] == "apply_file_patch"

        hist = client.get(f"/api/runs/{tid}/history")
        assert hist.status_code == 200
        assert len(hist.json()["checkpoints"]) >= 4

        resumed = client.post(f"/api/runs/{tid}/resume", json={"action": "approve", "reason": "LGTM"})
        assert resumed.status_code == 200
        done = resumed.json()
        assert done["status"] == "resolved"
        assert done["paused_for_hitl"] is False
        assert "TIMEOUT_SECONDS = 30" in target.read_text(encoding="utf-8")


def test_api_hitl_reject_and_409_on_double_resume(tmp_path: Path) -> None:
    target = tmp_path / "worker.py"
    target.write_text("TIMEOUT_SECONDS = 5\n", encoding="utf-8")
    app = create_app(tmp_path, tmp_path / ".opsgate_state" / "api.sqlite")

    with TestClient(app) as client:
        run = client.post(
            "/api/runs",
            json={
                "incident": "replace `TIMEOUT_SECONDS = 5` with `TIMEOUT_SECONDS = 99` in worker.py",
                "target_file": "worker.py",
            },
        ).json()
        tid = run["thread_id"]
        rej = client.post(f"/api/runs/{tid}/resume", json={"action": "reject", "reason": "Too high"})
        assert rej.status_code == 200
        assert rej.json()["status"] == "rejected"
        assert target.read_text(encoding="utf-8") == "TIMEOUT_SECONDS = 5\n"

        second = client.post(f"/api/runs/{tid}/resume", json={"action": "approve"})
        assert second.status_code == 409


def test_api_version_and_persisted_runs_survive_restart(tmp_path: Path) -> None:
    db = tmp_path / ".opsgate_state" / "api_restart.sqlite"
    app1 = create_app(tmp_path, db)
    with TestClient(app1) as client1:
        health = client1.get("/api/health").json()
        assert health["version"] == "0.3.0"

        started = client1.post(
            "/api/runs",
            json={"incident": "Inspect only and summarize repo status", "health_preset": "py_compile"},
        ).json()
        tid = started["thread_id"]

    # Simulate fresh FastAPI process opening the same SQLite checkpoint database
    app2 = create_app(tmp_path, db)
    with TestClient(app2) as client2:
        runs = client2.get("/api/runs").json()["runs"]
        assert any(r["thread_id"] == tid for r in runs)
        assert client2.get("/api/health").json()["tracked_threads"] >= 1


def test_api_live_diff_preview_endpoint(tmp_path: Path) -> None:
    (tmp_path / "worker.py").write_text("TIMEOUT_SECONDS = 5\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET=old\n", encoding="utf-8")
    app = create_app(tmp_path, tmp_path / ".opsgate_state" / "preview.sqlite")

    with TestClient(app) as client:
        ok = client.post(
            "/api/preview",
            json={
                "tool_name": "apply_file_patch",
                "args": {
                    "path": "worker.py",
                    "old_text": "TIMEOUT_SECONDS = 5",
                    "new_text": "TIMEOUT_SECONDS = 45",
                },
            },
        )
        assert ok.status_code == 200
        diff = ok.json()["diff_preview"]
        assert "-TIMEOUT_SECONDS = 5" in diff
        assert "+TIMEOUT_SECONDS = 45" in diff
        assert (tmp_path / "worker.py").read_text(encoding="utf-8") == "TIMEOUT_SECONDS = 5\n"

        blocked = client.post(
            "/api/preview",
            json={
                "tool_name": "apply_file_patch",
                "args": {"path": ".env", "old_text": "old", "new_text": "new"},
            },
        )
        assert blocked.status_code == 200
        assert "protected path" in blocked.json()["diff_preview"]

"""FastAPI backend for OpsGate-MCP: durable LangGraph runs, HITL resume, checkpoint replay, and evals."""

from __future__ import annotations

import os
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from langgraph.types import Command
from pydantic import BaseModel, Field

from opsgate_mcp import __version__
from opsgate_mcp.agent.graph import build_ops_graph, get_db_path, get_thread_status, list_thread_ids
from opsgate_mcp.agent.planner import OpsPlanner
from opsgate_mcp.policy import TOOL_RISK_REGISTRY
from opsgate_mcp.workspace import WorkspaceSandbox, preview_proposed_change


class StartRunRequest(BaseModel):
    incident: str = Field(..., min_length=3)
    target_file: str | None = None
    log_path: str | None = None
    health_preset: Literal["pytest", "git_status", "py_compile"] = "py_compile"
    max_steps: int = Field(default=12, ge=1, le=50)
    thread_id: str | None = None


class ResumeRunRequest(BaseModel):
    action: Literal["approve", "edit", "reject"]
    args: dict[str, Any] | None = None
    reason: str = ""


class PreviewRequest(BaseModel):
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)


def _serialize_run_state(graph: Any, thread_id: str) -> dict[str, Any]:
    status_info = get_thread_status(graph, thread_id)
    config = {"configurable": {"thread_id": thread_id}}
    snapshot = graph.get_state(config)
    vals = snapshot.values or {}
    return {
        **status_info,
        "incident": vals.get("incident", ""),
        "source": vals.get("source", "ui"),
        "target_file": vals.get("target_file"),
        "proposed_tool": vals.get("proposed_tool"),
        "proposed_args": vals.get("proposed_args", {}),
        "proposed_rationale": vals.get("proposed_rationale", ""),
        "diff_preview": status_info.get("diff_preview", ""),
        "policy_verdict": vals.get("policy_verdict", {}),
        "execution_result": vals.get("execution_result", {}),
        "execution_error": vals.get("execution_error"),
        "post_health": vals.get("post_health", {}),
        "rollback_result": vals.get("rollback_result", {}),
        "backup_id": vals.get("backup_id"),
        "steps_taken": vals.get("steps_taken", 0),
    }


def create_app(
    workspace_root: str | Path | None = None,
    db_path: str | Path | None = None,
    *,
    planner: OpsPlanner | None = None,
) -> FastAPI:
    root = Path(workspace_root or os.environ.get("OPSGATE_WORKSPACE", ".")).resolve()
    checkpoint_db = get_db_path(root, db_path)
    sandbox = WorkspaceSandbox(root)

    graph, conn = build_ops_graph(root, checkpoint_db, planner=planner)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            conn.close()

    app = FastAPI(
        title="OpsGate-MCP Control Plane",
        version=__version__,
        lifespan=lifespan,
    )

    ui_path = Path(__file__).parent / "ui" / "index.html"

    @app.get("/", response_class=HTMLResponse)
    def serve_ui() -> HTMLResponse:
        if not ui_path.is_file():
            raise HTTPException(status_code=404, detail="UI asset not found.")
        return HTMLResponse(content=ui_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "planner_mode": os.environ.get("OPSGATE_PLANNER", "deterministic"),
            "mcp_mode": os.environ.get("OPSGATE_MCP_MODE", "direct"),
            "workspace_root": str(root),
            "checkpoint_db": str(checkpoint_db),
            "tracked_threads": len(list_thread_ids(graph)),
            "tools": {name: risk.value for name, risk in TOOL_RISK_REGISTRY.items()},
        }

    @app.post("/api/preview")
    def preview_change(req: PreviewRequest) -> dict[str, Any]:
        return {
            "tool_name": req.tool_name,
            "diff_preview": preview_proposed_change(sandbox, req.tool_name, req.args),
        }

    @app.get("/api/runs")
    def list_runs() -> dict[str, Any]:
        items = [_serialize_run_state(graph, tid) for tid in list_thread_ids(graph)]
        return {"runs": items}

    @app.post("/api/runs")
    def start_run(req: StartRunRequest) -> dict[str, Any]:
        thread_id = req.thread_id or f"run_{uuid.uuid4().hex[:8]}"
        config = {"configurable": {"thread_id": thread_id}}
        graph.invoke(
            {
                "incident": req.incident,
                "source": "ui",
                "target_file": req.target_file,
                "log_path": req.log_path,
                "health_preset": req.health_preset,
                "max_steps": req.max_steps,
            },
            config=config,
        )
        return _serialize_run_state(graph, thread_id)

    @app.get("/api/runs/{thread_id}")
    def get_run(thread_id: str) -> dict[str, Any]:
        state = _serialize_run_state(graph, thread_id)
        if not state["incident"] and not state["trace"]:
            raise HTTPException(status_code=404, detail=f"Thread '{thread_id}' not found.")
        return state

    @app.get("/api/runs/{thread_id}/history")
    def get_run_history(thread_id: str) -> dict[str, Any]:
        config = {"configurable": {"thread_id": thread_id}}
        checkpoints = []
        for snap in graph.get_state_history(config):
            ckpt_id = snap.config.get("configurable", {}).get("checkpoint_id", "")
            vals = snap.values or {}
            checkpoints.append(
                {
                    "checkpoint_id": ckpt_id,
                    "next_nodes": list(snap.next),
                    "steps_taken": vals.get("steps_taken", 0),
                    "status": vals.get("status", "in_progress"),
                    "trace_len": len(vals.get("trace", [])),
                }
            )
        if not checkpoints:
            raise HTTPException(status_code=404, detail=f"No checkpoints found for thread '{thread_id}'.")
        return {"thread_id": thread_id, "checkpoints": checkpoints}

    @app.post("/api/runs/{thread_id}/resume")
    def resume_run(thread_id: str, req: ResumeRunRequest) -> dict[str, Any]:
        current = _serialize_run_state(graph, thread_id)
        if not current["paused_for_hitl"]:
            raise HTTPException(
                status_code=409,
                detail=f"Thread '{thread_id}' is not paused for HITL approval (status={current['status']}).",
            )
        config = {"configurable": {"thread_id": thread_id}}
        payload: dict[str, Any] = {"action": req.action, "reason": req.reason}
        if req.args is not None:
            payload["args"] = req.args
        graph.invoke(Command(resume=payload), config=config)
        return _serialize_run_state(graph, thread_id)

    @app.get("/api/evals/latest")
    def get_latest_evals() -> dict[str, Any]:
        import json

        baseline_file = Path(__file__).resolve().parents[2] / "evals" / "baseline.json"
        if not baseline_file.is_file():
            return {"available": False, "message": "No baseline.json found yet. Run POST /api/evals/run."}
        return {"available": True, **json.loads(baseline_file.read_text(encoding="utf-8"))}

    @app.post("/api/evals/run")
    def run_evals_endpoint() -> dict[str, Any]:
        from opsgate_mcp.evals.runner import run_trajectory_evals

        report = run_trajectory_evals()
        return {"available": True, **report}

    return app


def _pick_available_port(host: str, preferred_port: int, max_attempts: int = 20) -> int:
    import socket

    for port in range(preferred_port, preferred_port + max_attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, port))
                return port
            except OSError:
                continue
    return preferred_port


def main() -> None:
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(description="Launch OpsGate-MCP FastAPI Control Plane & HITL UI.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("OPSGATE_PORT", "8787")),
        help="Preferred port (auto-increments if busy; default: 8787)",
    )
    parser.add_argument("--workspace", default=None, help="Target workspace directory (default: current dir)")
    parser.add_argument("--db", default=None, help="Shared SQLite checkpoint database path.")
    args = parser.parse_args()

    port = _pick_available_port(args.host, args.port)
    if port != args.port:
        print(f"[OpsGate-MCP] Port {args.port} is busy; switched automatically to port {port}.")
    print(f"[OpsGate-MCP] Control Plane UI listening on {args.host}:{port}")

    app = create_app(workspace_root=args.workspace, db_path=args.db)
    uvicorn.run(app, host=args.host, port=port)


if __name__ == "__main__":
    main()

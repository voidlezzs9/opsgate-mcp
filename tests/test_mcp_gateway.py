"""End-to-end tests for MCP Safety Gateway mode (ticket flow, API resume, auto-rollback, deny, blocking wait)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from langgraph.types import Command

from opsgate_mcp.agent.graph import build_ops_graph
from opsgate_mcp.api import create_app
from opsgate_mcp.mcp_server import create_mcp_server


def _extract_tool_json(result: Any) -> dict[str, Any]:
    """Extract the JSON dict payload from a FastMCP v2 call_tool response."""
    # MCPServer.call_tool returns (content_blocks, structured_content) or a CallToolResult-like object
    if isinstance(result, dict):
        return result
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
        return result[1]
    structured = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        return structured
    content = getattr(result, "content", result)
    if isinstance(content, (list, tuple)) and content:
        text = getattr(content[0], "text", None)
        if isinstance(text, str):
            return json.loads(text)
    raise AssertionError(f"Unable to decode MCP tool result: {result!r}")


@pytest.mark.asyncio
async def test_gateway_ticket_flow_approved_via_api(tmp_path: Path) -> None:
    target = tmp_path / "service.py"
    target.write_text("PORT = 8000\n", encoding="utf-8")
    db_path = tmp_path / ".opsgate_state" / "shared.sqlite"

    server = create_mcp_server(
        tmp_path,
        db_path=db_path,
        mode="gateway",
        approval_base_url="http://127.0.0.1:8787",
    )
    raw = await server.call_tool(
        "apply_file_patch",
        {
            "path": "service.py",
            "old_text": "PORT = 8000",
            "new_text": "PORT = 8080",
            "reason": "Avoid port conflict",
        },
    )
    ticket = _extract_tool_json(raw)
    assert ticket["status"] == "awaiting_approval"
    assert ticket["thread_id"].startswith("mcp_")
    assert "-PORT = 8000" in ticket["diff_preview"]
    assert "+PORT = 8080" in ticket["diff_preview"]
    assert ticket["thread_id"] in ticket["approval_url"]
    # File must remain untouched until approved in Control Plane UI
    assert target.read_text(encoding="utf-8") == "PORT = 8000\n"

    # Control Plane API sees the incoming MCP Gateway request and approves it
    app = create_app(tmp_path, db_path)
    with TestClient(app) as client:
        runs = client.get("/api/runs").json()["runs"]
        matched = next(r for r in runs if r["thread_id"] == ticket["thread_id"])
        assert matched["source"] == "mcp_gateway"
        assert matched["paused_for_hitl"] is True

        resumed = client.post(
            f"/api/runs/{ticket['thread_id']}/resume",
            json={"action": "approve", "reason": "Verified diff"},
        )
        assert resumed.status_code == 200
        assert resumed.json()["status"] == "resolved"

    assert target.read_text(encoding="utf-8") == "PORT = 8080\n"

    # External MCP agent polls get_approval_status
    polled = _extract_tool_json(await server.call_tool("get_approval_status", {"thread_id": ticket["thread_id"]}))
    assert polled["status"] == "resolved"
    assert polled["backup_id"].startswith("bkp_")


@pytest.mark.asyncio
async def test_gateway_auto_rollback_on_broken_patch(tmp_path: Path) -> None:
    target = tmp_path / "calc.py"
    original = "def add(a, b):\n    return a + b\n"
    target.write_text(original, encoding="utf-8")
    db_path = tmp_path / ".opsgate_state" / "shared.sqlite"

    server = create_mcp_server(tmp_path, db_path=db_path, mode="gateway")
    ticket = _extract_tool_json(
        await server.call_tool(
            "apply_file_patch",
            {
                "path": "calc.py",
                "old_text": "return a + b",
                "new_text": "return a + + (",
                "reason": "Broken patch test",
                "health_preset": "py_compile",
            },
        )
    )
    assert ticket["status"] == "awaiting_approval"

    app = create_app(tmp_path, db_path)
    with TestClient(app) as client:
        resumed = client.post(
            f"/api/runs/{ticket['thread_id']}/resume",
            json={"action": "approve", "reason": "Approve to verify rollback"},
        )
        assert resumed.status_code == 200
        assert resumed.json()["status"] == "rolled_back"

    assert target.read_text(encoding="utf-8") == original
    polled = _extract_tool_json(await server.call_tool("get_approval_status", {"thread_id": ticket["thread_id"]}))
    assert polled["status"] == "rolled_back"
    assert polled["rollback_result"]["verified"] is True


@pytest.mark.asyncio
async def test_gateway_denies_protected_env_write_without_pause(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
    db_path = tmp_path / ".opsgate_state" / "shared.sqlite"

    server = create_mcp_server(tmp_path, db_path=db_path, mode="gateway")
    res = _extract_tool_json(
        await server.call_tool(
            "apply_file_patch",
            {
                "path": ".env",
                "old_text": "secret",
                "new_text": "leaked",
                "reason": "Should be denied",
            },
        )
    )
    assert res["status"] == "denied"
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "API_KEY=secret\n"


@pytest.mark.asyncio
async def test_gateway_blocking_wait_resolves_when_human_approves(tmp_path: Path) -> None:
    cfg = tmp_path / "config.json"
    cfg.write_text('{\n  "db": {\n    "pool": 4\n  }\n}\n', encoding="utf-8")
    db_path = tmp_path / ".opsgate_state" / "shared.sqlite"

    server = create_mcp_server(tmp_path, db_path=db_path, mode="gateway")

    def _approve_later() -> None:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            time.sleep(0.1)
            graph, conn = build_ops_graph(tmp_path, db_path)
            try:
                from opsgate_mcp.agent.graph import list_thread_ids, get_thread_status

                for tid in list_thread_ids(graph):
                    if get_thread_status(graph, tid)["paused_for_hitl"]:
                        graph.invoke(Command(resume={"action": "approve"}), config={"configurable": {"thread_id": tid}})
                        return
            finally:
                conn.close()

    approver = threading.Thread(target=_approve_later, daemon=True)
    approver.start()

    res = _extract_tool_json(
        await server.call_tool(
            "update_config_value",
            {
                "path": "config.json",
                "key": "db.pool",
                "value": 16,
                "reason": "Raise DB pool via gateway",
                "wait_for_approval": True,
                "timeout_s": 5,
            },
        )
    )
    approver.join(timeout=2.0)
    assert res["status"] == "resolved"
    assert json.loads(cfg.read_text(encoding="utf-8"))["db"]["pool"] == 16

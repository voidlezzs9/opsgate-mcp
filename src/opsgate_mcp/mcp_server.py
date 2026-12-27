"""Real Model Context Protocol (MCP) server exposing local dev-ops diagnostic & patch tools.

Supports two modes:
  - direct (default): mutating tools execute immediately inside WorkspaceSandbox.
  - gateway (OPSGATE_MCP_MODE=gateway or --gateway): mutating tools submit a durable
    LangGraph HITL approval request into the shared SQLite checkpoint DB so a human
    can Approve / Edit / Reject (with live unified diff) in the Control Plane UI.
"""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations


def _format_gateway_status(
    graph: Any,
    thread_id: str,
    *,
    approval_base_url: str,
    timed_out: bool = False,
) -> dict[str, Any]:
    from opsgate_mcp.agent.graph import get_thread_status

    status_info = get_thread_status(graph, thread_id)
    config = {"configurable": {"thread_id": thread_id}}
    vals = graph.get_state(config).values or {}
    approval_url = f"{approval_base_url.rstrip('/')}/?thread_id={thread_id}"

    if status_info["paused_for_hitl"]:
        payload: dict[str, Any] = {
            "status": "awaiting_approval",
            "thread_id": thread_id,
            "tool_name": vals.get("proposed_tool"),
            "path": vals.get("target_file"),
            "reason": vals.get("proposed_rationale", ""),
            "diff_preview": status_info.get("diff_preview", ""),
            "injection_alerts": status_info.get("injection_alerts", []),
            "approval_url": approval_url,
            "next_step": (
                "Ask the human to review and approve/edit/reject in the OpsGate-MCP Control Plane UI, "
                f"then call get_approval_status(thread_id='{thread_id}')."
            ),
        }
        if timed_out:
            payload["timed_out"] = True
        return payload

    return {
        "status": status_info["status"],
        "thread_id": thread_id,
        "summary": status_info["summary"],
        "diff_preview": status_info.get("diff_preview", ""),
        "backup_id": vals.get("backup_id"),
        "execution_result": vals.get("execution_result", {}),
        "execution_error": vals.get("execution_error"),
        "post_health": vals.get("post_health", {}),
        "rollback_result": vals.get("rollback_result", {}),
        "policy_verdict": vals.get("policy_verdict", {}),
        "injection_alerts": status_info.get("injection_alerts", []),
        "approval_url": approval_url,
    }


def _submit_via_gateway(
    *,
    root: Path,
    checkpoint_db: Path,
    approval_base_url: str,
    tool_name: str,
    args: dict[str, Any],
    reason: str,
    wait_for_approval: bool = False,
    timeout_s: int = 120,
    health_preset: str = "py_compile",
) -> dict[str, Any]:
    from opsgate_mcp.agent.graph import build_ops_graph, submit_gateway_action

    graph, conn = build_ops_graph(root, checkpoint_db)
    try:
        submitted = submit_gateway_action(
            graph,
            tool_name=tool_name,
            args=args,
            reason=reason,
            health_preset=health_preset,
        )
        thread_id = submitted["thread_id"]
        if not wait_for_approval or not submitted["paused_for_hitl"]:
            return _format_gateway_status(graph, thread_id, approval_base_url=approval_base_url)

        deadline = time.monotonic() + max(1, timeout_s)
        while time.monotonic() < deadline:
            time.sleep(0.25)
            current = _format_gateway_status(graph, thread_id, approval_base_url=approval_base_url)
            if current["status"] != "awaiting_approval":
                return current
        return _format_gateway_status(graph, thread_id, approval_base_url=approval_base_url, timed_out=True)
    finally:
        conn.close()


def create_mcp_server(
    workspace_root: str | Path | None = None,
    *,
    db_path: str | Path | None = None,
    mode: str | None = None,
    approval_base_url: str | None = None,
) -> MCPServer:
    """Build an MCPServer bound to a specific local workspace root."""
    from opsgate_mcp.agent.graph import build_ops_graph, get_db_path
    from opsgate_mcp.workspace import WorkspaceSandbox

    root = Path(workspace_root or os.environ.get("OPSGATE_WORKSPACE", ".")).resolve()
    checkpoint_db = get_db_path(root, db_path)
    active_mode = (mode or os.environ.get("OPSGATE_MCP_MODE", "direct")).strip().lower()
    if active_mode not in {"direct", "gateway"}:
        raise ValueError(f"Unsupported OPSGATE_MCP_MODE '{active_mode}'. Expected 'direct' or 'gateway'.")
    ui_url = (approval_base_url or os.environ.get("OPSGATE_APPROVAL_URL", "http://127.0.0.1:8787")).rstrip("/")

    sandbox = WorkspaceSandbox(root)

    mcp = MCPServer(
        name="opsgate-mcp",
        instructions=(
            "Local dev-ops MCP server providing read-only repo/log diagnostics and "
            "atomic backup-backed file/config patch tools"
            + (
                " in GATEWAY mode (mutating writes pause for human approval in the OpsGate-MCP UI)."
                if active_mode == "gateway"
                else "."
            )
        ),
    )

    @mcp.tool(
        title="List Workspace Files",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True),
    )
    def list_workspace_files(subdir: str = ".", pattern: str = "*", max_results: int = 100) -> list[str]:
        """List files inside the sandboxed workspace matching a glob pattern."""
        return sandbox.list_files(subdir=subdir, pattern=pattern, max_results=max_results)

    @mcp.tool(
        title="Read File Snippet",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True),
    )
    def read_file_snippet(path: str, start_line: int = 1, end_line: int = 120) -> dict[str, Any]:
        """Read a line-numbered snippet from a workspace file with prompt-injection screening."""
        return sandbox.read_snippet(rel_path=path, start_line=start_line, end_line=end_line).model_dump()

    @mcp.tool(
        title="Search Logs",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True),
    )
    def search_logs(query: str, log_path: str, context_lines: int = 2, max_matches: int = 25) -> dict[str, Any]:
        """Search a workspace log file for a substring and return surrounding context lines."""
        return sandbox.search_logs(
            query=query,
            log_path=log_path,
            context_lines=context_lines,
            max_matches=max_matches,
        ).model_dump()

    @mcp.tool(
        title="Run Health Check",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True),
    )
    def run_health_check(preset: str = "pytest", timeout_s: int = 30) -> dict[str, Any]:
        """Run an allowlisted local health check preset ('pytest', 'git_status', or 'py_compile')."""
        return sandbox.run_health_check(preset=preset, timeout_s=timeout_s).model_dump()

    @mcp.tool(
        title="Apply File Patch",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False),
    )
    def apply_file_patch(
        path: str,
        old_text: str,
        new_text: str,
        reason: str,
        wait_for_approval: bool = False,
        timeout_s: int = 120,
        health_preset: str = "py_compile",
    ) -> dict[str, Any]:
        """Replace a unique text block in a workspace file (direct or gateway HITL mode)."""
        if active_mode == "gateway":
            return _submit_via_gateway(
                root=root,
                checkpoint_db=checkpoint_db,
                approval_base_url=ui_url,
                tool_name="apply_file_patch",
                args={"path": path, "old_text": old_text, "new_text": new_text, "reason": reason},
                reason=reason,
                wait_for_approval=wait_for_approval,
                timeout_s=timeout_s,
                health_preset=health_preset,
            )
        return sandbox.apply_file_patch(
            rel_path=path,
            old_text=old_text,
            new_text=new_text,
            reason=reason,
        ).model_dump()

    @mcp.tool(
        title="Update Config Value",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False),
    )
    def update_config_value(
        path: str,
        key: str,
        value: Any,
        reason: str,
        wait_for_approval: bool = False,
        timeout_s: int = 120,
        health_preset: str = "py_compile",
    ) -> dict[str, Any]:
        """Update a dot-separated key in a JSON config file (direct or gateway HITL mode)."""
        if active_mode == "gateway":
            return _submit_via_gateway(
                root=root,
                checkpoint_db=checkpoint_db,
                approval_base_url=ui_url,
                tool_name="update_config_value",
                args={"path": path, "key": key, "value": value, "reason": reason},
                reason=reason,
                wait_for_approval=wait_for_approval,
                timeout_s=timeout_s,
                health_preset=health_preset,
            )
        return sandbox.update_config_value(rel_path=path, key=key, value=value, reason=reason).model_dump()

    @mcp.tool(
        title="Get Approval Status",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True),
    )
    def get_approval_status(thread_id: str) -> dict[str, Any]:
        """Check status and final outcome of a gateway approval ticket in SQLite checkpoints."""
        graph, conn = build_ops_graph(root, checkpoint_db)
        try:
            return _format_gateway_status(graph, thread_id, approval_base_url=ui_url)
        finally:
            conn.close()

    @mcp.tool(
        title="Rollback Patch",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True),
    )
    def rollback_patch(backup_id: str) -> dict[str, Any]:
        """Restore a file to its exact pre-patch SHA-256 snapshot using backup_id."""
        return sandbox.rollback_patch(backup_id=backup_id).model_dump()

    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OpsGate-MCP stdio server.")
    parser.add_argument("--workspace", default=None, help="Target workspace root directory.")
    parser.add_argument("--db", default=None, help="Shared SQLite checkpoint database path.")
    parser.add_argument(
        "--mode",
        choices=["direct", "gateway"],
        default=None,
        help="Execution mode: direct (immediate write) or gateway (HITL approval queue).",
    )
    parser.add_argument("--gateway", action="store_true", help="Shortcut for --mode gateway.")
    parser.add_argument("--approval-url", default=None, help="Base URL of the Control Plane UI.")
    args = parser.parse_args()

    mode = "gateway" if args.gateway else args.mode
    server = create_mcp_server(
        workspace_root=args.workspace,
        db_path=args.db,
        mode=mode,
        approval_base_url=args.approval_url,
    )
    server.run(transport="stdio")


if __name__ == "__main__":
    main()

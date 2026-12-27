"""Real Model Context Protocol (MCP) server exposing local dev-ops diagnostic & patch tools."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations


def create_mcp_server(workspace_root: str | Path | None = None) -> MCPServer:
    """Build an MCPServer bound to a specific local workspace root."""
    from opsgate_mcp.workspace import WorkspaceSandbox

    root = Path(workspace_root or os.environ.get("OPSGATE_WORKSPACE", ".")).resolve()
    sandbox = WorkspaceSandbox(root)

    mcp = MCPServer(
        name="opsgate-mcp",
        instructions=(
            "Local dev-ops MCP server providing read-only repo/log diagnostics and "
            "atomic backup-backed file/config patch tools."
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
    def apply_file_patch(path: str, old_text: str, new_text: str, reason: str) -> dict[str, Any]:
        """Replace a unique text block in a workspace file after saving an atomic SHA-256 backup."""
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
    def update_config_value(path: str, key: str, value: Any, reason: str) -> dict[str, Any]:
        """Update a dot-separated key in a JSON config file after saving an atomic SHA-256 backup."""
        return sandbox.update_config_value(rel_path=path, key=key, value=value, reason=reason).model_dump()

    @mcp.tool(
        title="Rollback Patch",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True),
    )
    def rollback_patch(backup_id: str) -> dict[str, Any]:
        """Restore a file to its exact pre-patch SHA-256 snapshot using backup_id."""
        return sandbox.rollback_patch(backup_id=backup_id).model_dump()

    return mcp


def main() -> None:
    server = create_mcp_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()

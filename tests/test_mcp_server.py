"""Tests for FastMCP server tool registration, ToolAnnotations, and end-to-end tool calls."""

from __future__ import annotations

from pathlib import Path

import pytest

from opsgate_mcp.mcp_server import create_mcp_server


@pytest.mark.asyncio
async def test_mcp_server_registers_all_tools_with_annotations(tmp_path: Path) -> None:
    (tmp_path / "sample.py").write_text("VALUE = 1\n", encoding="utf-8")
    server = create_mcp_server(tmp_path)

    tools = await server.list_tools()
    by_name = {t.name: t for t in tools}

    expected_read_only = {"list_workspace_files", "read_file_snippet", "search_logs", "run_health_check"}
    expected_mutating = {"apply_file_patch", "update_config_value", "rollback_patch"}

    assert expected_read_only.issubset(by_name.keys())
    assert expected_mutating.issubset(by_name.keys())

    for name in expected_read_only:
        assert by_name[name].annotations is not None
        assert by_name[name].annotations.read_only_hint is True
        assert by_name[name].annotations.destructive_hint is False

    for name in expected_mutating:
        assert by_name[name].annotations is not None
        assert by_name[name].annotations.read_only_hint is False
        assert by_name[name].annotations.destructive_hint is True


@pytest.mark.asyncio
async def test_mcp_server_tool_call_roundtrip(tmp_path: Path) -> None:
    (tmp_path / "service.py").write_text("PORT = 8000\n", encoding="utf-8")
    server = create_mcp_server(tmp_path)

    list_res = await server.call_tool("list_workspace_files", {"pattern": "*.py"})
    assert "service.py" in str(list_res)

    patch_res = await server.call_tool(
        "apply_file_patch",
        {
            "path": "service.py",
            "old_text": "PORT = 8000",
            "new_text": "PORT = 8080",
            "reason": "Avoid port conflict",
        },
    )
    assert "PORT = 8080" in (tmp_path / "service.py").read_text(encoding="utf-8")
    assert "bkp_" in str(patch_res)

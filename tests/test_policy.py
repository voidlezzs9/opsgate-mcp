"""Tests for deterministic policy gate, HITL routing, and budget enforcement."""

from __future__ import annotations

from opsgate_mcp.models import RiskLevel, ToolDecision
from opsgate_mcp.policy import evaluate_tool_call


def test_read_only_tools_allowed_without_hitl() -> None:
    verdict = evaluate_tool_call("read_file_snippet", {"path": "src/app.py"})
    assert verdict.risk_level == RiskLevel.READ_ONLY
    assert verdict.decision == ToolDecision.ALLOW


def test_mutating_tools_require_hitl() -> None:
    verdict = evaluate_tool_call(
        "apply_file_patch",
        {"path": "src/app.py", "old_text": "a", "new_text": "b", "reason": "fix bug"},
    )
    assert verdict.risk_level == RiskLevel.MUTATING
    assert verdict.decision == ToolDecision.REQUIRE_HITL


def test_protected_paths_denied_even_with_hitl() -> None:
    verdict = evaluate_tool_call(
        "apply_file_patch",
        {"path": ".env.production", "old_text": "a", "new_text": "b", "reason": "change key"},
    )
    assert verdict.decision == ToolDecision.DENY


def test_step_budget_halts_loop() -> None:
    verdict = evaluate_tool_call("list_workspace_files", {}, steps_taken=12, max_steps=12)
    assert verdict.decision == ToolDecision.DENY
    assert "Step budget exceeded" in verdict.reason


def test_auto_rollback_allowed_after_failed_health_check() -> None:
    verdict = evaluate_tool_call("rollback_patch", {"backup_id": "bkp_12345"}, auto_approve_rollback=True)
    assert verdict.decision == ToolDecision.ALLOW


def test_unknown_tool_denied() -> None:
    verdict = evaluate_tool_call("exec_raw_shell", {"cmd": "rm -rf /"})
    assert verdict.decision == ToolDecision.DENY

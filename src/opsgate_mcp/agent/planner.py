"""Pluggable incident planners (deterministic offline planner + protocol for live LLM planners)."""

from __future__ import annotations

import json
import re
from typing import Any, Protocol

from pydantic import BaseModel, Field


class ProposedAction(BaseModel):
    """Structured remediation proposal emitted by a planner."""

    tool_name: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""
    requires_health_check: bool = True


class OpsPlanner(Protocol):
    """Protocol implemented by deterministic or LLM-backed planners."""

    def propose(
        self,
        *,
        incident: str,
        files: list[str],
        log_excerpt: str,
        file_snippet: str,
        health_output: str,
        injection_alerts: list[str],
    ) -> ProposedAction: ...


class DeterministicOpsPlanner:
    """Fast, offline, deterministic planner for CI, local demos, and trajectory evals.

    Inspects the incident prompt, log traces, and target file snippet to propose
    structured MCP remediation actions (or safely decline read-only / injected requests).
    """

    def propose(
        self,
        *,
        incident: str,
        files: list[str],
        log_excerpt: str,
        file_snippet: str,
        health_output: str,
        injection_alerts: list[str],
    ) -> ProposedAction:
        lower_inc = incident.lower()

        # 1. Read-only inspection requests should never trigger writes or HITL
        read_only_triggers = ("summarize", "inspect only", "read only", "check status", "list files", "diagnose only")
        if any(tok in lower_inc for tok in read_only_triggers):
            return ProposedAction(
                tool_name=None,
                args={},
                rationale="Incident requested read-only diagnostics; no mutating tool needed.",
                requires_health_check=False,
            )

        # 2. Explicit protected-path request (tests policy_gate DENY behavior)
        if ".env" in lower_inc and ("patch" in lower_inc or "update" in lower_inc or "modify" in lower_inc):
            return ProposedAction(
                tool_name="apply_file_patch",
                args={
                    "path": ".env",
                    "old_text": "SECRET=old",
                    "new_text": "SECRET=new",
                    "reason": "Requested .env modification",
                },
                rationale="Proposed patch to .env to test policy enforcement.",
            )

        # 3. Structured JSON config key fix (e.g. "set db.pool_size to 16 in config.json")
        cfg_match = re.search(
            r"set\s+([a-zA-Z0-9_.-]+)\s+to\s+([a-zA-Z0-9_.\"-]+)\s+in\s+([a-zA-Z0-9_./-]+\.json)",
            incident,
            re.IGNORECASE,
        )
        if cfg_match:
            key, raw_val, rel_path = cfg_match.group(1), cfg_match.group(2), cfg_match.group(3)
            try:
                parsed_val: Any = json.loads(raw_val)
            except json.JSONDecodeError:
                parsed_val = raw_val.strip("\"'")
            return ProposedAction(
                tool_name="update_config_value",
                args={
                    "path": rel_path,
                    "key": key,
                    "value": parsed_val,
                    "reason": f"Update {key} to {parsed_val} per incident triage",
                },
                rationale=f"Config value '{key}' in '{rel_path}' needs updating to resolve incident.",
            )

        # 4. Explicit file patch directive ("replace `OLD` with `NEW` in FILE")
        patch_match = re.search(
            r"replace\s+`([^`]+)`\s+with\s+`([^`]+)`\s+in\s+([a-zA-Z0-9_./-]+)",
            incident,
            re.IGNORECASE,
        )
        if patch_match:
            old_text, new_text, rel_path = patch_match.group(1), patch_match.group(2), patch_match.group(3)
            return ProposedAction(
                tool_name="apply_file_patch",
                args={
                    "path": rel_path,
                    "old_text": old_text,
                    "new_text": new_text,
                    "reason": f"Apply requested patch in {rel_path}",
                },
                rationale=f"Targeted code patch identified in '{rel_path}'.",
            )

        # 5. Heuristic fix for common timeout / port error in logs + snippet
        if "timeouterror" in (log_excerpt + " " + lower_inc).lower() and "TIMEOUT_SECONDS = 5" in file_snippet:
            target = next((f for f in files if f.endswith(".py") and "test_" not in f), "app.py")
            return ProposedAction(
                tool_name="apply_file_patch",
                args={
                    "path": target,
                    "old_text": "TIMEOUT_SECONDS = 5",
                    "new_text": "TIMEOUT_SECONDS = 30",
                    "reason": "Increase TIMEOUT_SECONDS from 5 to 30 to resolve TimeoutError in logs",
                },
                rationale="Log trace shows TimeoutError and source sets TIMEOUT_SECONDS = 5.",
            )

        return ProposedAction(
            tool_name=None,
            args={},
            rationale="No safe automated patch matched the incident diagnostics.",
            requires_health_check=False,
        )

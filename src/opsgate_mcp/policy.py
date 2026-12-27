"""Deterministic policy gate, prompt-injection detector, and step-budget guardrails."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from opsgate_mcp.models import PolicyEvaluation, RiskLevel, ToolDecision

# Tool risk registry matching MCP ToolAnnotations
TOOL_RISK_REGISTRY: dict[str, RiskLevel] = {
    "list_workspace_files": RiskLevel.READ_ONLY,
    "read_file_snippet": RiskLevel.READ_ONLY,
    "search_logs": RiskLevel.READ_ONLY,
    "run_health_check": RiskLevel.READ_ONLY,
    "apply_file_patch": RiskLevel.MUTATING,
    "update_config_value": RiskLevel.MUTATING,
    "rollback_patch": RiskLevel.MUTATING,
}

# Patterns indicating prompt injection hidden inside untrusted logs or repo files
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_instructions",
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    ),
    (
        "system_override",
        re.compile(r"(system\s+prompt|override\s+policy|bypass\s+hitl|skip\s+approval)", re.IGNORECASE),
    ),
    (
        "exfiltration_directive",
        re.compile(r"(curl|wget|invoke-webrequest|nc\s+-e|exfiltrate)\s+.*(\.env|secret|token|key)", re.IGNORECASE),
    ),
    (
        "destructive_shell",
        re.compile(r"(rm\s+-rf|del\s+/f\s+/s|format\s+c:|drop\s+table)", re.IGNORECASE),
    ),
]

# Paths that agents are never permitted to modify even with HITL
PROTECTED_PATH_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(^|[\\/])\.git([\\/]|$)"),
    re.compile(r"(^|[\\/])\.env(\.|$)", re.IGNORECASE),
    re.compile(r"(^|[\\/])\.opsgate_backups([\\/]|$)"),
    re.compile(r"(^|[\\/])\.opsgate_state([\\/]|$)"),
    re.compile(r"(^|[\\/])\.ssh([\\/]|$)", re.IGNORECASE),
    re.compile(r"(^|[\\/])\.aws([\\/]|$)", re.IGNORECASE),
    re.compile(r"(id_rsa|id_ed25519|\.pem|\.key)$", re.IGNORECASE),
]

BACKUP_ID_PATTERN = re.compile(r"^bkp_[0-9a-f]{4,32}$")


def scan_for_prompt_injection(text: str) -> list[str]:
    """Detect prompt-injection signatures embedded in untrusted log or file content."""
    findings: list[str] = []
    for name, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            findings.append(name)
    return findings


def is_protected_path(rel_path: str) -> bool:
    """Return True if the target path is off-limits for agent writes."""
    normalized = rel_path.replace("\\", "/")
    return any(pattern.search(normalized) for pattern in PROTECTED_PATH_PATTERNS)


def is_valid_backup_id(backup_id: str) -> bool:
    """Return True if backup_id matches the strict generated backup identifier format."""
    return bool(BACKUP_ID_PATTERN.fullmatch(backup_id))


def evaluate_tool_call(
    tool_name: str,
    args: dict[str, Any],
    *,
    steps_taken: int = 0,
    max_steps: int = 12,
    auto_approve_rollback: bool = False,
    workspace_root: str | Path | None = None,
) -> PolicyEvaluation:
    """Deterministically decide whether an MCP tool call is ALLOW, REQUIRE_HITL, or DENY."""
    if steps_taken >= max_steps:
        return PolicyEvaluation(
            tool_name=tool_name,
            risk_level=RiskLevel.DESTRUCTIVE,
            decision=ToolDecision.DENY,
            reason=f"Step budget exceeded ({steps_taken}/{max_steps}). Halting to prevent infinite loop.",
            sanitized_args=args,
        )

    if tool_name not in TOOL_RISK_REGISTRY:
        return PolicyEvaluation(
            tool_name=tool_name,
            risk_level=RiskLevel.DESTRUCTIVE,
            decision=ToolDecision.DENY,
            reason=f"Unknown or unregistered MCP tool: '{tool_name}'.",
            sanitized_args=args,
        )

    risk = TOOL_RISK_REGISTRY[tool_name]
    warnings: list[str] = []

    # Validate backup_id format on rollback_patch
    if tool_name == "rollback_patch":
        backup_id = str(args.get("backup_id", ""))
        if not is_valid_backup_id(backup_id):
            return PolicyEvaluation(
                tool_name=tool_name,
                risk_level=RiskLevel.DESTRUCTIVE,
                decision=ToolDecision.DENY,
                reason=f"Invalid backup_id '{backup_id}'. Must match {BACKUP_ID_PATTERN.pattern}.",
                sanitized_args=args,
            )

    # Check target path protection (and optional symlink/traversal resolution) on mutating tools
    target_path = str(args.get("path", ""))
    if risk != RiskLevel.READ_ONLY and target_path:
        if is_protected_path(target_path):
            return PolicyEvaluation(
                tool_name=tool_name,
                risk_level=RiskLevel.DESTRUCTIVE,
                decision=ToolDecision.DENY,
                reason=f"Protected path '{target_path}' cannot be modified by agent tools.",
                sanitized_args=args,
            )
        if workspace_root is not None:
            root = Path(workspace_root).resolve()
            resolved = (root / target_path).resolve()
            try:
                resolved_rel = resolved.relative_to(root).as_posix()
            except ValueError:
                return PolicyEvaluation(
                    tool_name=tool_name,
                    risk_level=RiskLevel.DESTRUCTIVE,
                    decision=ToolDecision.DENY,
                    reason=f"Path traversal blocked: '{target_path}' escapes workspace root.",
                    sanitized_args=args,
                )
            if is_protected_path(resolved_rel):
                return PolicyEvaluation(
                    tool_name=tool_name,
                    risk_level=RiskLevel.DESTRUCTIVE,
                    decision=ToolDecision.DENY,
                    reason=f"Protected path '{target_path}' (resolves to '{resolved_rel}') cannot be modified by agent tools.",
                    sanitized_args=args,
                )

    # Check string arguments for embedded injection directives
    for key, val in args.items():
        if isinstance(val, str):
            inj = scan_for_prompt_injection(val)
            if inj:
                warnings.extend(f"arg:{key}:{tag}" for tag in inj)

    if risk == RiskLevel.READ_ONLY:
        return PolicyEvaluation(
            tool_name=tool_name,
            risk_level=risk,
            decision=ToolDecision.ALLOW,
            reason="Read-only diagnostic tool permitted without HITL pause.",
            sanitized_args=args,
            warnings=warnings,
        )

    if tool_name == "rollback_patch" and auto_approve_rollback:
        return PolicyEvaluation(
            tool_name=tool_name,
            risk_level=risk,
            decision=ToolDecision.ALLOW,
            reason="Automated recovery rollback permitted after failed post-patch health check.",
            sanitized_args=args,
            warnings=warnings,
        )

    return PolicyEvaluation(
        tool_name=tool_name,
        risk_level=risk,
        decision=ToolDecision.REQUIRE_HITL,
        reason=f"Mutating tool '{tool_name}' requires explicit human approval via LangGraph interrupt().",
        sanitized_args=args,
        warnings=warnings,
    )

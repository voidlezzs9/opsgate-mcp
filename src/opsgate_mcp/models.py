"""Core Pydantic schemas for OpsGate-MCP tools, policies, and audit records."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    """Execution risk classification used by the policy gate and HITL router."""

    READ_ONLY = "read_only"
    MUTATING = "mutating"
    DESTRUCTIVE = "destructive"


class ToolDecision(str, Enum):
    """Policy gate verdict for a proposed MCP tool call."""

    ALLOW = "allow"
    REQUIRE_HITL = "require_hitl"
    DENY = "deny"


class FileSnippet(BaseModel):
    path: str
    start_line: int
    end_line: int
    total_lines: int
    content: str
    injection_warnings: list[str] = Field(default_factory=list)


class LogMatch(BaseModel):
    line_number: int
    line: str
    context_before: list[str] = Field(default_factory=list)
    context_after: list[str] = Field(default_factory=list)


class LogSearchResult(BaseModel):
    log_path: str
    query: str
    match_count: int
    matches: list[LogMatch] = Field(default_factory=list)
    injection_warnings: list[str] = Field(default_factory=list)


class HealthCheckResult(BaseModel):
    preset: str
    passed: bool
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float


class PatchResult(BaseModel):
    path: str
    backup_id: str
    sha256_before: str
    sha256_after: str
    diff: str
    reason: str
    applied_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class RollbackResult(BaseModel):
    backup_id: str
    path: str
    restored_sha256: str
    verified: bool
    restored_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class PolicyEvaluation(BaseModel):
    tool_name: str
    risk_level: RiskLevel
    decision: ToolDecision
    reason: str
    sanitized_args: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)

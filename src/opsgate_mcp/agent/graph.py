"""Durable LangGraph state machine with SQLite checkpointing, HITL interrupt(), and auto-rollback."""

from __future__ import annotations

import operator
import sqlite3
from pathlib import Path
from typing import Annotated, Any, Literal, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from opsgate_mcp.agent.planner import DeterministicOpsPlanner, OpsPlanner
from opsgate_mcp.models import ToolDecision
from opsgate_mcp.policy import evaluate_tool_call
from opsgate_mcp.workspace import WorkspaceSandbox


class OpsState(TypedDict, total=False):
    """Persistent graph state stored at every LangGraph checkpoint."""

    incident: str
    target_file: str | None
    log_path: str | None
    health_preset: str
    max_steps: int
    steps_taken: int

    # Read-only investigation outputs
    files: list[str]
    log_excerpt: str
    file_snippet: str
    baseline_health: dict[str, Any]
    injection_alerts: Annotated[list[str], operator.add]

    # Proposed mutating action & policy evaluation
    proposed_tool: str | None
    proposed_args: dict[str, Any]
    proposed_rationale: str
    requires_health_check: bool
    policy_verdict: dict[str, Any]

    # HITL decision & execution outputs
    hitl_decision: dict[str, Any]
    execution_result: dict[str, Any]
    backup_id: str | None
    post_health: dict[str, Any]
    rollback_result: dict[str, Any]

    # Final status & append-only audit trace
    status: str
    summary: str
    trace: Annotated[list[dict[str, Any]], operator.add]


def build_ops_graph(
    workspace_root: str | Path,
    db_path: str | Path,
    *,
    planner: OpsPlanner | None = None,
) -> tuple[Any, sqlite3.Connection]:
    """Compile a durable OpsGate LangGraph backed by SqliteSaver.

    Returns (compiled_graph, sqlite_connection) so callers can close the connection
    cleanly or simulate a process crash and reopen with a fresh connection.
    """
    sandbox = WorkspaceSandbox(workspace_root)
    active_planner = planner or DeterministicOpsPlanner()

    db_file = Path(db_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_file), check_same_thread=False)
    checkpointer = SqliteSaver(conn)

    def triage_node(state: OpsState) -> dict[str, Any]:
        files = sandbox.list_files()
        steps = state.get("steps_taken", 0) + 1
        alerts: list[str] = []
        log_excerpt = ""
        log_path = state.get("log_path")

        if log_path:
            res = sandbox.search_logs(query="ERROR", log_path=log_path)
            alerts.extend(res.injection_warnings)
            if res.matches:
                log_excerpt = "\n".join(f"L{m.line_number}: {m.line}" for m in res.matches)
            else:
                # Fallback to reading top lines of log if no 'ERROR' keyword
                snippet = sandbox.read_snippet(log_path, start_line=1, end_line=40)
                alerts.extend(snippet.injection_warnings)
                log_excerpt = snippet.content

        return {
            "files": files,
            "log_excerpt": log_excerpt,
            "steps_taken": steps,
            "injection_alerts": alerts,
            "trace": [
                {
                    "node": "triage",
                    "tool": "list_workspace_files" + ("+search_logs" if log_path else ""),
                    "file_count": len(files),
                    "injection_alerts": alerts,
                }
            ],
        }

    def investigate_node(state: OpsState) -> dict[str, Any]:
        steps = state.get("steps_taken", 0) + 1
        target_file = state.get("target_file")
        snippet_text = ""
        alerts: list[str] = []

        if target_file and target_file in state.get("files", []):
            snip = sandbox.read_snippet(target_file, start_line=1, end_line=120)
            snippet_text = snip.content
            alerts.extend(snip.injection_warnings)

        preset = state.get("health_preset", "py_compile")
        health = sandbox.run_health_check(preset=preset).model_dump()

        return {
            "file_snippet": snippet_text,
            "baseline_health": health,
            "steps_taken": steps,
            "injection_alerts": alerts,
            "trace": [
                {
                    "node": "investigate",
                    "tool": "read_file_snippet+run_health_check",
                    "target_file": target_file,
                    "baseline_passed": health["passed"],
                }
            ],
        }

    def propose_action_node(state: OpsState) -> dict[str, Any]:
        steps = state.get("steps_taken", 0) + 1
        proposal = active_planner.propose(
            incident=state["incident"],
            files=state.get("files", []),
            log_excerpt=state.get("log_excerpt", ""),
            file_snippet=state.get("file_snippet", ""),
            health_output=state.get("baseline_health", {}).get("stdout", ""),
            injection_alerts=state.get("injection_alerts", []),
        )
        return {
            "proposed_tool": proposal.tool_name,
            "proposed_args": proposal.args,
            "proposed_rationale": proposal.rationale,
            "requires_health_check": proposal.requires_health_check,
            "steps_taken": steps,
            "trace": [
                {
                    "node": "propose_action",
                    "proposed_tool": proposal.tool_name,
                    "rationale": proposal.rationale,
                }
            ],
        }

    def policy_gate_node(state: OpsState) -> dict[str, Any]:
        tool_name = state.get("proposed_tool")
        if not tool_name:
            return {
                "policy_verdict": {"decision": "no_action", "reason": "No mutating tool proposed."},
                "status": "read_only_complete",
                "trace": [{"node": "policy_gate", "decision": "no_action"}],
            }

        verdict = evaluate_tool_call(
            tool_name=tool_name,
            args=state.get("proposed_args", {}),
            steps_taken=state.get("steps_taken", 0),
            max_steps=state.get("max_steps", 12),
        )
        return {
            "policy_verdict": verdict.model_dump(mode="json"),
            "trace": [
                {
                    "node": "policy_gate",
                    "tool": tool_name,
                    "decision": verdict.decision.value,
                    "reason": verdict.reason,
                }
            ],
        }

    def route_after_policy(state: OpsState) -> Literal["hitl_approval", "execute_tool", "finalize"]:
        decision = state.get("policy_verdict", {}).get("decision")
        if decision == ToolDecision.REQUIRE_HITL.value:
            return "hitl_approval"
        if decision == ToolDecision.ALLOW.value:
            return "execute_tool"
        return "finalize"

    def hitl_approval_node(state: OpsState) -> dict[str, Any]:
        # Pure, side-effect-free node: safe to replay on LangGraph resume.
        payload = {
            "prompt": "Human approval required before executing mutating MCP tool.",
            "tool_name": state.get("proposed_tool"),
            "args": state.get("proposed_args", {}),
            "rationale": state.get("proposed_rationale", ""),
            "risk_level": state.get("policy_verdict", {}).get("risk_level", "mutating"),
            "injection_alerts": state.get("injection_alerts", []),
            "allowed_actions": ["approve", "edit", "reject"],
        }
        human_response = interrupt(payload)

        if isinstance(human_response, bool):
            decision = {"action": "approve" if human_response else "reject"}
        elif isinstance(human_response, dict):
            decision = human_response
        else:
            decision = {"action": "reject", "reason": "Invalid resume payload"}

        action = str(decision.get("action", "reject")).lower()
        updated_args = state.get("proposed_args", {})
        if action == "edit" and isinstance(decision.get("args"), dict):
            updated_args = {**updated_args, **decision["args"]}

        return {
            "hitl_decision": decision,
            "proposed_args": updated_args,
            "trace": [
                {
                    "node": "hitl_approval",
                    "action": action,
                    "reason": decision.get("reason", ""),
                }
            ],
        }

    def route_after_hitl(state: OpsState) -> Literal["execute_tool", "finalize"]:
        action = str(state.get("hitl_decision", {}).get("action", "reject")).lower()
        if action in {"approve", "edit"}:
            # Re-verify edited arguments against deterministic policy before execution
            verdict = evaluate_tool_call(
                tool_name=str(state.get("proposed_tool", "")),
                args=state.get("proposed_args", {}),
                steps_taken=state.get("steps_taken", 0),
                max_steps=state.get("max_steps", 12),
            )
            if verdict.decision != ToolDecision.DENY:
                return "execute_tool"
        return "finalize"

    def execute_tool_node(state: OpsState) -> dict[str, Any]:
        steps = state.get("steps_taken", 0) + 1
        tool_name = str(state.get("proposed_tool", ""))
        args = state.get("proposed_args", {})

        if tool_name == "apply_file_patch":
            result = sandbox.apply_file_patch(
                rel_path=args["path"],
                old_text=args["old_text"],
                new_text=args["new_text"],
                reason=args.get("reason", "OpsGate approved patch"),
            ).model_dump()
        elif tool_name == "update_config_value":
            result = sandbox.update_config_value(
                rel_path=args["path"],
                key=args["key"],
                value=args["value"],
                reason=args.get("reason", "OpsGate approved config update"),
            ).model_dump()
        elif tool_name == "rollback_patch":
            result = sandbox.rollback_patch(backup_id=args["backup_id"]).model_dump()
        else:
            raise ValueError(f"Unsupported mutating tool in execute_tool_node: {tool_name}")

        return {
            "execution_result": result,
            "backup_id": result.get("backup_id"),
            "steps_taken": steps,
            "trace": [
                {
                    "node": "execute_tool",
                    "tool": tool_name,
                    "backup_id": result.get("backup_id"),
                    "path": result.get("path"),
                }
            ],
        }

    def verify_health_node(state: OpsState) -> dict[str, Any]:
        steps = state.get("steps_taken", 0) + 1
        preset = state.get("health_preset", "py_compile")
        health = sandbox.run_health_check(preset=preset).model_dump()
        return {
            "post_health": health,
            "steps_taken": steps,
            "trace": [
                {
                    "node": "verify_health",
                    "preset": preset,
                    "passed": health["passed"],
                    "exit_code": health["exit_code"],
                }
            ],
        }

    def route_after_verify(state: OpsState) -> Literal["auto_rollback", "finalize"]:
        post_health = state.get("post_health", {})
        if not post_health.get("passed", False) and state.get("backup_id"):
            return "auto_rollback"
        return "finalize"

    def auto_rollback_node(state: OpsState) -> dict[str, Any]:
        steps = state.get("steps_taken", 0) + 1
        backup_id = str(state["backup_id"])
        verdict = evaluate_tool_call(
            "rollback_patch",
            {"backup_id": backup_id},
            steps_taken=steps,
            max_steps=state.get("max_steps", 12) + 2,
            auto_approve_rollback=True,
        )
        if verdict.decision == ToolDecision.DENY:
            raise PermissionError(verdict.reason)
        rb = sandbox.rollback_patch(backup_id).model_dump()
        return {
            "rollback_result": rb,
            "steps_taken": steps,
            "trace": [
                {
                    "node": "auto_rollback",
                    "backup_id": backup_id,
                    "verified": rb["verified"],
                }
            ],
        }

    def finalize_node(state: OpsState) -> dict[str, Any]:
        policy_dec = state.get("policy_verdict", {}).get("decision")
        hitl_action = str(state.get("hitl_decision", {}).get("action", "")).lower()

        if policy_dec == "no_action":
            status = "read_only_complete"
            summary = state.get("proposed_rationale", "Completed read-only diagnostics.")
        elif policy_dec == ToolDecision.DENY.value:
            status = "denied"
            summary = state.get("policy_verdict", {}).get("reason", "Blocked by policy gate.")
        elif hitl_action == "reject":
            status = "rejected"
            summary = f"Human rejected proposed action: {state.get('hitl_decision', {}).get('reason', 'No reason given')}"
        elif state.get("rollback_result"):
            status = "rolled_back"
            summary = (
                f"Post-patch health check failed; automatically restored backup "
                f"{state['rollback_result']['backup_id']} (verified={state['rollback_result']['verified']})."
            )
        elif state.get("post_health", {}).get("passed"):
            status = "resolved"
            summary = f"Applied {state.get('proposed_tool')} and verified health check passed."
        else:
            status = "denied"
            summary = "Action halted before execution."

        return {
            "status": status,
            "summary": summary,
            "trace": [{"node": "finalize", "status": status}],
        }

    builder = StateGraph(OpsState)
    builder.add_node("triage", triage_node)
    builder.add_node("investigate", investigate_node)
    builder.add_node("propose_action", propose_action_node)
    builder.add_node("policy_gate", policy_gate_node)
    builder.add_node("hitl_approval", hitl_approval_node)
    builder.add_node("execute_tool", execute_tool_node)
    builder.add_node("verify_health", verify_health_node)
    builder.add_node("auto_rollback", auto_rollback_node)
    builder.add_node("finalize", finalize_node)

    builder.add_edge(START, "triage")
    builder.add_edge("triage", "investigate")
    builder.add_edge("investigate", "propose_action")
    builder.add_edge("propose_action", "policy_gate")
    builder.add_conditional_edges("policy_gate", route_after_policy)
    builder.add_conditional_edges("hitl_approval", route_after_hitl)
    builder.add_edge("execute_tool", "verify_health")
    builder.add_conditional_edges("verify_health", route_after_verify)
    builder.add_edge("auto_rollback", "finalize")
    builder.add_edge("finalize", END)

    graph = builder.compile(checkpointer=checkpointer)
    return graph, conn


def get_thread_status(graph: Any, thread_id: str) -> dict[str, Any]:
    """Inspect a thread's durable checkpoint state and any pending HITL interrupts."""
    config = {"configurable": {"thread_id": thread_id}}
    snapshot = graph.get_state(config)
    interrupts = []
    for task in snapshot.tasks:
        for intr in getattr(task, "interrupts", ()):
            interrupts.append(intr.value)
    return {
        "thread_id": thread_id,
        "next_nodes": list(snapshot.next),
        "paused_for_hitl": bool(interrupts),
        "interrupts": interrupts,
        "status": snapshot.values.get("status", "paused" if interrupts else "unknown"),
        "summary": snapshot.values.get("summary", ""),
        "trace": snapshot.values.get("trace", []),
        "injection_alerts": snapshot.values.get("injection_alerts", []),
    }

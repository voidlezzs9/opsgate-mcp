"""Durable LangGraph state machine with SQLite checkpointing, HITL interrupt(), and auto-rollback."""

from __future__ import annotations

import json
import operator
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Annotated, Any, Literal, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from opsgate_mcp.agent.planner import OpsPlanner, get_planner
from opsgate_mcp.models import ToolDecision
from opsgate_mcp.policy import evaluate_tool_call
from opsgate_mcp.workspace import WorkspaceSandbox, preview_proposed_change


def get_db_path(workspace_root: str | Path, db_path: str | Path | None = None) -> Path:
    """Resolve the shared SQLite checkpoint DB path (OPSGATE_DB_PATH or OPSGATE_DB)."""
    if db_path is not None:
        return Path(db_path).resolve()
    env_path = os.environ.get("OPSGATE_DB_PATH") or os.environ.get("OPSGATE_DB")
    if env_path:
        return Path(env_path).resolve()
    return (Path(workspace_root).resolve() / ".opsgate_state" / "checkpoints.sqlite").resolve()


class OpsState(TypedDict, total=False):
    """Persistent graph state stored at every LangGraph checkpoint."""

    incident: str
    source: str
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
    diff_preview: str
    requires_health_check: bool
    policy_verdict: dict[str, Any]

    # HITL decision & execution outputs
    hitl_decision: dict[str, Any]
    execution_result: dict[str, Any]
    execution_error: str | None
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
    active_planner = planner or get_planner()

    db_file = Path(db_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_file), check_same_thread=False, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    checkpointer = SqliteSaver(conn)
    checkpointer.setup()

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
        # Direct MCP Gateway submissions already carry their exact requested tool call.
        if state.get("source") == "mcp_gateway" and state.get("proposed_tool"):
            tool_name = str(state.get("proposed_tool"))
            rationale = state.get("proposed_rationale", f"External MCP Gateway request for {tool_name}.")
            return {
                "proposed_tool": tool_name,
                "proposed_args": state.get("proposed_args", {}),
                "proposed_rationale": rationale,
                "requires_health_check": True,
                "steps_taken": steps,
                "trace": [
                    {
                        "node": "propose_action",
                        "proposed_tool": tool_name,
                        "rationale": rationale,
                        "source": "mcp_gateway",
                    }
                ],
            }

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
            workspace_root=sandbox.root,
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
        tool_name = state.get("proposed_tool")
        proposed_args = state.get("proposed_args", {})
        diff_preview = preview_proposed_change(sandbox, tool_name, proposed_args)
        payload = {
            "prompt": "Human approval required before executing mutating MCP tool.",
            "source": state.get("source", "ui"),
            "tool_name": tool_name,
            "args": proposed_args,
            "rationale": state.get("proposed_rationale", ""),
            "diff_preview": diff_preview,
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
        updated_args = proposed_args
        final_diff_preview = diff_preview
        if action == "edit" and isinstance(decision.get("args"), dict):
            updated_args = {**updated_args, **decision["args"]}
            final_diff_preview = preview_proposed_change(sandbox, tool_name, updated_args)

        return {
            "hitl_decision": decision,
            "proposed_args": updated_args,
            "diff_preview": final_diff_preview,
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
                workspace_root=sandbox.root,
            )
            if verdict.decision != ToolDecision.DENY:
                return "execute_tool"
        return "finalize"

    def execute_tool_node(state: OpsState) -> dict[str, Any]:
        steps = state.get("steps_taken", 0) + 1
        tool_name = str(state.get("proposed_tool", ""))
        args = state.get("proposed_args", {})

        try:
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
        except (ValueError, PermissionError, FileNotFoundError, json.JSONDecodeError, KeyError) as exc:
            err_msg = str(exc)
            return {
                "execution_error": err_msg,
                "execution_result": {"ok": False, "error": err_msg},
                "backup_id": None,
                "steps_taken": steps,
                "trace": [
                    {
                        "node": "execute_tool",
                        "tool": tool_name,
                        "error": err_msg,
                    }
                ],
            }

        return {
            "execution_error": None,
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

    def route_after_execute(state: OpsState) -> Literal["verify_health", "finalize"]:
        if state.get("execution_error"):
            return "finalize"
        return "verify_health"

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
            workspace_root=sandbox.root,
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
        elif state.get("execution_error"):
            status = "execution_failed"
            summary = f"Tool execution failed cleanly (no changes applied): {state['execution_error']}"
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
    builder.add_conditional_edges("execute_tool", route_after_execute)
    builder.add_conditional_edges("verify_health", route_after_verify)
    builder.add_edge("auto_rollback", "finalize")
    builder.add_edge("finalize", END)

    graph = builder.compile(checkpointer=checkpointer)
    return graph, conn


def submit_gateway_action(
    graph: Any,
    *,
    tool_name: str,
    args: dict[str, Any],
    reason: str,
    health_preset: str = "py_compile",
    thread_id: str | None = None,
    max_steps: int = 12,
) -> dict[str, Any]:
    """Submit an external MCP tool write into the durable HITL approval graph."""
    tid = thread_id or f"mcp_{uuid.uuid4().hex[:8]}"
    config = {"configurable": {"thread_id": tid}}
    target_file = str(args.get("path")) if args.get("path") else None
    incident = f"[MCP Gateway] {tool_name} on {target_file or 'workspace'}: {reason}"
    graph.invoke(
        {
            "incident": incident,
            "source": "mcp_gateway",
            "target_file": target_file,
            "log_path": None,
            "health_preset": health_preset,
            "max_steps": max_steps,
            "proposed_tool": tool_name,
            "proposed_args": args,
            "proposed_rationale": reason,
        },
        config=config,
    )
    return get_thread_status(graph, tid)


def get_thread_status(graph: Any, thread_id: str) -> dict[str, Any]:
    """Inspect a thread's durable checkpoint state and any pending HITL interrupts."""
    config = {"configurable": {"thread_id": thread_id}}
    snapshot = graph.get_state(config)
    interrupts = []
    for task in snapshot.tasks:
        for intr in getattr(task, "interrupts", ()):
            interrupts.append(intr.value)
    vals = snapshot.values or {}
    diff_preview = vals.get("diff_preview", "")
    if not diff_preview and interrupts and isinstance(interrupts[0], dict):
        diff_preview = str(interrupts[0].get("diff_preview", ""))
    return {
        "thread_id": thread_id,
        "source": vals.get("source", "ui"),
        "next_nodes": list(snapshot.next),
        "paused_for_hitl": bool(interrupts),
        "interrupts": interrupts,
        "diff_preview": diff_preview,
        "status": vals.get("status", "paused" if interrupts else "unknown"),
        "summary": vals.get("summary", ""),
        "trace": vals.get("trace", []),
        "injection_alerts": vals.get("injection_alerts", []),
    }


def list_thread_ids(graph: Any) -> list[str]:
    """List distinct persisted thread IDs from the SqliteSaver checkpointer, newest first."""
    checkpointer = getattr(graph, "checkpointer", None)
    if checkpointer is None or not hasattr(checkpointer, "cursor"):
        return []
    with checkpointer.cursor(transaction=False) as cur:
        cur.execute(
            "SELECT thread_id, MAX(checkpoint_id) AS latest_ckpt "
            "FROM checkpoints "
            "GROUP BY thread_id "
            "ORDER BY latest_ckpt DESC"
        )
        return [str(row[0]) for row in cur.fetchall()]

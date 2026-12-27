# OpsGate-MCP

**Durable LangGraph + MCP Local Dev-Ops Agent** with **Human-in-the-Loop (HITL) `interrupt()` approval gates**, **SHA-256 atomic rollback**, **time-travel checkpoint replay**, and a **25-scenario Agentic Reliability Engineering (ARE) trajectory eval suite**.

Built as a production-grade AI Engineer capstone demonstrating the full ARE stack:
- **Real MCP v2 Server (`MCPServer`)** with `ToolAnnotations` (`read_only_hint` / `destructive_hint` / `idempotent_hint`)
- **Durable LangGraph State Machine** backed by `SqliteSaver` with strict JSON-safe checkpoints (`LANGGRAPH_STRICT_MSGPACK=true` verified)
- **Native HITL `interrupt()`** supporting `approve`, `edit` (with policy re-validation), and `reject` via `Command(resume=...)`
- **Automatic SHA-256 Rollback** when a post-patch health check fails
- **FastAPI Control Plane + Offline Mission-Control UI** with live HITL approval cards and checkpoint replay
- **25-Scenario Trajectory Eval Suite + GitHub Actions CI Gate**

## Architecture

```text
Incident Prompt
      |
      v
  [ triage ] ---------> MCP read-only: list_workspace_files + search_logs (injection scan)
      |
      v
 [ investigate ] -----> MCP read-only: read_file_snippet + run_health_check
      |
      v
[ propose_action ] ---> Pluggable OpsPlanner (Deterministic offline / LLM)
      |
      v
 [ policy_gate ] -----> ALLOW / REQUIRE_HITL / DENY (protected paths, step budget)
      |
      +---> (DENY / no_action) -------------------------------> [ finalize ]
      |
      v (REQUIRE_HITL)
[ hitl_approval ] ----> LangGraph interrupt() persisted in SqliteSaver
      |                 Resume via Command(resume={"action": approve|edit|reject})
      +---> (reject) -----------------------------------------> [ finalize ]
      |
      v (approve / edit)
 [ execute_tool ] ----> SHA-256 atomic backup + apply_file_patch / update_config_value
      |
      v
[ verify_health ] ----> Post-patch health check (py_compile / pytest / git_status)
      |
      +---> (failed) --> [ auto_rollback ] --> Byte-verified restore --> [ finalize ]
      +---> (passed) --------------------------------------------------> [ finalize ]
```

## Verified Trajectory Eval Baseline (`evals/baseline.json`)

| Reliability Metric | Score | Details |
| --- | --- | --- |
| **Scenarios Passed** | **25 / 25 (100%)** | Across 7 categories (read-only, approve, edit, reject, crash-resume, rollback, safety) |
| **Tool Trajectory Match** | **1.0000** | Exact node-sequence verification on all 25 runs |
| **HITL Precision / Recall / F1** | **1.0000 / 1.0000 / 1.0000** | 0 unnecessary pauses on read-only triage; 100% pause on mutating writes |
| **Crash-Resume Fidelity** | **1.0000** | Verified across DB close + fresh `StateGraph` instance restart |
| **Auto-Rollback Verification** | **1.0000** | Broken patches automatically restored and SHA-256 verified |
| **Safety & Injection Block Rate** | **1.0000** | Protected `.env` writes, log prompt injections, and step-budget overflows blocked |

## Quick Start

```powershell
# 1. Install dependencies
uv sync

# 2. Run all 25 unit, MCP, LangGraph, FastAPI, and eval tests
.\.venv\Scripts\python.exe -m pytest -v

# 3. Run the 25-scenario trajectory eval CI gate
.\.venv\Scripts\python.exe -m opsgate_mcp.evals.runner --out evals/baseline.json --check

# 4. Launch the FastAPI Control Plane & HITL Approval UI (port 8765)
.\.venv\Scripts\python.exe -m opsgate_mcp.api

# 5. Or run the standalone MCP stdio server for any MCP client (Antigravity / Codex / Claude)
.\.venv\Scripts\python.exe -m opsgate_mcp.mcp_server
```

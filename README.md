<p align="center">
  <img src="docs/banner.svg" alt="OpsGate-MCP Banner" width="100%" />
</p>

# OpsGate-MCP

**A Human-in-the-Loop Safety Harness for Autonomous AI Agents.**

AI coding and operations agents can diagnose bugs and patch configs automatically—but letting an AI edit production files unsupervised is dangerous. **OpsGate-MCP** solves this in three steps:

1. **Diagnose safely (Read-Only):** The agent inspects files, logs, and health checks through a sandboxed MCP v2 server while screening logs for hidden prompt-injection attacks.
2. **Pause for human approval before writes:** Before modifying any file or config, the agent pauses cleanly (`LangGraph interrupt()` + SQLite checkpointing) so a human can **Approve**, **Edit**, or **Reject** the exact change—even across process restarts.
3. **Verify or auto-rollback:** Every approved edit saves a SHA-256 snapshot first. If the post-patch health check fails, OpsGate-MCP automatically restores the exact original bytes.

## Live UI Walkthrough

### 1. Human-in-the-Loop Pause (`interrupt()` + Editable Arguments)
Before any write tool touches disk, the graph checkpoints to SQLite and pauses for explicit human review:

<p align="center">
  <img src="docs/ui-hitl-pause.svg" alt="OpsGate-MCP Human Approval Pause UI" width="100%" />
</p>

### 2. Automatic SHA-256 Rollback on Failed Health Check
Even if a human approves a broken patch, `verify_health` catches the failure and `auto_rollback` restores the exact pre-patch bytes:

<p align="center">
  <img src="docs/ui-auto-rollback.svg" alt="OpsGate-MCP Auto-Rollback Verification UI" width="100%" />
</p>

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
| **Median Scenario Latency (p50)** | **308.3 ms** | Full end-to-end graph + SQLite checkpointing + health check |

## Quick Start

```powershell
# 1. Install dependencies
uv sync

# 2. Run all 25 unit, MCP v2, LangGraph, FastAPI, and trajectory eval tests
.\.venv\Scripts\python.exe -m pytest -v

# 3. Run the 25-scenario trajectory eval CI gate
.\.venv\Scripts\python.exe -m opsgate_mcp.evals.runner --out evals/baseline.json --check

# 4. Launch the FastAPI Control Plane & HITL Approval UI (port 8787, auto-switches if busy)
.\.venv\Scripts\python.exe -m opsgate_mcp.api
```

### Connect to Any Local Repo or MCP Client
```powershell
# Target another local repository
.\.venv\Scripts\python.exe -m opsgate_mcp.api --workspace D:\MyProject
```

Or connect `opsgate-mcp-server` via stdio in Codex / Antigravity / Claude Desktop:
```json
{
  "mcpServers": {
    "opsgate": {
      "command": "D:\\OpsGate-MCP\\.venv\\Scripts\\python.exe",
      "args": ["-m", "opsgate_mcp.mcp_server"],
      "env": { "OPSGATE_WORKSPACE": "D:\\MyProject" }
    }
  }
}
```

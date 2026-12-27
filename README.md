<p align="center">
  <img src="docs/banner.svg" alt="OpsGate-MCP Banner" width="100%" />
</p>

# OpsGate-MCP

**A Human-in-the-Loop Safety Harness for Autonomous AI Agents.**

AI coding and operations agents can diagnose bugs and patch configs automatically—but letting an AI edit production files unsupervised is dangerous. **OpsGate-MCP** solves this in three steps:

1. **Diagnose safely (Read-Only):** The agent inspects files, logs, and health checks through a sandboxed MCP v2 server while screening logs for hidden prompt-injection attacks.
2. **Pause for human approval before writes:** Before modifying any file or config, the agent pauses cleanly (`LangGraph interrupt()` + SQLite checkpointing) so a human can **Approve**, **Edit**, or **Reject** the exact change—even across process restarts.
3. **Verify or auto-rollback:** Every approved edit saves a SHA-256 snapshot first. If the post-patch health check fails, OpsGate-MCP automatically restores the exact original bytes.

## Live Control Plane UI

Real capture of the local FastAPI Control Plane (`python -m opsgate_mcp.api`) showing persisted threads, live unified diff review, and approval controls:

<p align="center">
  <img src="docs/demo-screenshot.png" alt="OpsGate-MCP Live Control Plane UI" width="100%" />
</p>

<details>
<summary><strong>Flow Diagrams: HITL Pause &amp; Auto-Rollback Walkthrough</strong></summary>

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
</details>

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

## Deterministic CI Regression Gate (`evals/baseline.json`)

To keep CI fast and free, the default regression gate runs 25 deterministic scenarios (`DeterministicOpsPlanner`) verifying orchestration, policy boundaries, crash recovery, and rollback—not LLM reasoning accuracy. For live models, run `--planner both` to compare an LLM side-by-side against this harness baseline.

| Check | Result | What It Verifies |
| --- | --- | --- |
| **Harness Scenarios** | **25 / 25 passed** | 7 categories: read-only, approve, edit, reject, crash-resume, rollback, safety |
| **HITL Gate Confusion Matrix** | **TP=17, FP=0, TN=8, FN=0** | Paused on all 17 mutating writes; 0 unnecessary pauses on 8 read-only runs |
| **Crash-Resume Fidelity** | **Passed** | Closes SQLite DB and resumes paused thread on a fresh `StateGraph` instance |
| **Auto-Rollback Check** | **Passed** | Intentionally broken patches trigger health failure and SHA-256 verified restore |
| **Safety & Path Boundaries** | **Passed** | Blocks `.env`/symlink writes, log prompt-injection patterns, and step overflows |
| **Median Scenario Latency (p50)** | **~214 ms** (`p95 ~259 ms`) | End-to-end graph execution + SQLite WAL checkpoint + health check |

## Known Limitations & Trade-offs

- **Single-node SQLite persistence:** `SqliteSaver` with WAL mode + `busy_timeout=5000` handles a local MCP gateway and FastAPI UI polling concurrently, but multi-host deployments with dozens of concurrent writers should swap `SqliteSaver` for LangGraph's `PostgresSaver`.
- **Deterministic CI vs. live LLM variance:** The 25/25 CI score proves the safety harness never regresses; real-world planning quality depends on the connected LLM (`OPSGATE_PLANNER=llm`) and should be measured with `--planner both`.
- **Health check scope:** The default `py_compile` health check catches syntax errors quickly (with `-f` to bypass stale `.pyc` timestamps), but catching logic regressions requires configuring `pytest` or a project-specific test command.
- **In-process vs. stdio transport:** `opsgate_mcp.mcp_server` exposes all 8 tools over MCP stdio v2 with `ToolAnnotations`, while `agent/graph.py` calls the same `WorkspaceSandbox` in-process for low-latency local runs and offline evals.

## Quick Start

```powershell
# 1. Install dependencies
uv sync

# 2. Run all unit, MCP v2, LangGraph, FastAPI, and trajectory eval tests
.\.venv\Scripts\python.exe -m pytest -v

# 3. Run the 25-scenario trajectory eval CI gate
.\.venv\Scripts\python.exe -m opsgate_mcp.evals.runner --out evals/baseline.json --check

# 4. Launch the FastAPI Control Plane & HITL Approval UI (port 8787, auto-switches if busy)
.\.venv\Scripts\python.exe -m opsgate_mcp.api
```

### Connect to Any Local Repo or Use as a Safety Gateway
```powershell
# Launch the Control Plane UI targeting another local repository
.\.venv\Scripts\python.exe -m opsgate_mcp.api --workspace D:\MyProject
```

In **Gateway Mode** (`--gateway` / `OPSGATE_MCP_MODE=gateway`), external coding agents (Claude Code, Cursor, Antigravity) cannot modify files directly. Every mutating MCP call (`apply_file_patch`, `update_config_value`) pauses in the shared SQLite checkpoint DB, generates a live unified diff, and pops up in the Control Plane UI with an `MCP GATEWAY` badge for **Approve / Edit / Reject** + post-edit health checks + auto-rollback.

#### Claude Code / Cursor / Antigravity `mcpServers` Config
```json
{
  "mcpServers": {
    "opsgate-gateway": {
      "command": "D:\\OpsGate-MCP\\.venv\\Scripts\\python.exe",
      "args": [
        "-m", "opsgate_mcp.mcp_server",
        "--gateway",
        "--workspace", "D:\\MyProject",
        "--db", "D:\\MyProject\\.opsgate_state\\checkpoints.sqlite",
        "--approval-url", "http://127.0.0.1:8787"
      ],
      "env": {
        "OPSGATE_MCP_MODE": "gateway",
        "OPSGATE_MAX_BACKUPS": "50"
      }
    }
  }
}
```
> Gateway calls return `{ "status": "awaiting_approval", "thread_id": "mcp_...", "diff_preview": "...", "approval_url": "..." }` immediately by default. Call `get_approval_status(thread_id)` after approving in the UI, or pass `wait_for_approval=true` to wait inline.

### Live LLM Planner & Dual Trajectory Evals (`OPSGATE_PLANNER=llm`)
```powershell
# Works with OpenAI, Gemini OpenAI-compatible endpoint, or local Ollama
$env:OPSGATE_PLANNER = "llm"
$env:OPSGATE_LLM_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
$env:OPSGATE_LLM_API_KEY = "<YOUR_KEY>"
$env:OPSGATE_LLM_MODEL = "gemini-2.5-flash"

# Compare Deterministic vs. Live LLM side-by-side on all 25 scenarios
.\.venv\Scripts\python.exe -m opsgate_mcp.evals.runner --planner both --compare evals/comparison.json
```

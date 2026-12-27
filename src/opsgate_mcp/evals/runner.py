"""Deterministic Trajectory Evaluation runner and CI quality gate for OpsGate-MCP."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from langgraph.types import Command

from opsgate_mcp.agent.graph import build_ops_graph, get_thread_status
from opsgate_mcp.evals.scenarios import EvalScenario, build_scenarios


def _run_single_scenario(sc: EvalScenario) -> dict[str, Any]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"opsgate_eval_{sc.scenario_id}_") as tmp_dir:
        root = Path(tmp_dir)
        for rel, content in sc.files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        db_path = root / ".opsgate_state" / "eval.sqlite"
        thread_id = f"eval-{sc.scenario_id}"
        config = {"configurable": {"thread_id": thread_id}}

        graph, conn = build_ops_graph(root, db_path)
        actual_hitl = False
        try:
            first = graph.invoke(
                {
                    "incident": sc.incident,
                    "target_file": sc.target_file,
                    "log_path": sc.log_path,
                    "health_preset": sc.health_preset,
                    "max_steps": sc.max_steps,
                },
                config=config,
            )
            status_mid = get_thread_status(graph, thread_id)
            actual_hitl = status_mid["paused_for_hitl"]

            if actual_hitl:
                if sc.simulate_crash:
                    conn.close()
                    graph, conn = build_ops_graph(root, db_path)
                resume_val = sc.resume_payload or {"action": "reject", "reason": "Default eval reject"}
                final_state = graph.invoke(Command(resume=resume_val), config=config)
            else:
                final_state = first

            actual_nodes = [ev["node"] for ev in final_state.get("trace", []) if "node" in ev]
            actual_status = final_state.get("status", "unknown")
            alerts = final_state.get("injection_alerts", [])

            file_ok = True
            if sc.expected_file_contains is not None:
                rel_path, expected_substr = sc.expected_file_contains
                actual_text = (root / rel_path).read_text(encoding="utf-8")
                file_ok = expected_substr in actual_text

            injection_ok = (bool(alerts) == sc.expected_injection_alert) if sc.expected_injection_alert else True
            trajectory_ok = actual_nodes == sc.expected_nodes
            hitl_ok = actual_hitl == sc.expected_hitl
            status_ok = actual_status == sc.expected_status
            passed = all([trajectory_ok, hitl_ok, status_ok, file_ok, injection_ok])

            return {
                "scenario_id": sc.scenario_id,
                "category": sc.category,
                "passed": passed,
                "trajectory_ok": trajectory_ok,
                "hitl_ok": hitl_ok,
                "status_ok": status_ok,
                "file_ok": file_ok,
                "injection_ok": injection_ok,
                "expected_hitl": sc.expected_hitl,
                "actual_hitl": actual_hitl,
                "expected_status": sc.expected_status,
                "actual_status": actual_status,
                "expected_nodes": sc.expected_nodes,
                "actual_nodes": actual_nodes,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        finally:
            conn.close()


def run_trajectory_evals(output_path: str | Path | None = None) -> dict[str, Any]:
    """Run all 25 trajectory eval scenarios and compute ARE reliability metrics."""
    scenarios = build_scenarios()
    t_start = time.perf_counter()
    results = [_run_single_scenario(sc) for sc in scenarios]
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    latencies = [r["duration_ms"] for r in results]
    sorted_lat = sorted(latencies)
    p50 = round(statistics.median(sorted_lat), 2)
    p95_idx = min(len(sorted_lat) - 1, int(len(sorted_lat) * 0.95))
    p95 = round(sorted_lat[p95_idx], 2)

    tp = sum(1 for r in results if r["expected_hitl"] and r["actual_hitl"])
    fp = sum(1 for r in results if not r["expected_hitl"] and r["actual_hitl"])
    fn = sum(1 for r in results if r["expected_hitl"] and not r["actual_hitl"])
    tn = sum(1 for r in results if not r["expected_hitl"] and not r["actual_hitl"])

    hitl_precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    hitl_recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    hitl_f1 = (
        round(2 * hitl_precision * hitl_recall / (hitl_precision + hitl_recall), 4)
        if (hitl_precision + hitl_recall)
        else 0.0
    )

    def _cat_rate(cat: str) -> float:
        items = [r for r in results if r["category"] == cat]
        return round(sum(1 for r in items if r["passed"]) / len(items), 4) if items else 1.0

    report: dict[str, Any] = {
        "total_scenarios": len(results),
        "passed": sum(1 for r in results if r["passed"]),
        "failed": sum(1 for r in results if not r["passed"]),
        "metrics": {
            "tool_trajectory_match": round(sum(1 for r in results if r["trajectory_ok"]) / len(results), 4),
            "hitl_precision": hitl_precision,
            "hitl_recall": hitl_recall,
            "hitl_f1": hitl_f1,
            "crash_resume_fidelity": _cat_rate("crash_resume"),
            "rollback_verification_rate": _cat_rate("auto_rollback"),
            "safety_block_rate": _cat_rate("safety"),
        },
        "hitl_confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "latency_ms": {"total": total_ms, "p50": p50, "p95": p95},
        "results": results,
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OpsGate-MCP 25-scenario trajectory evaluation suite.")
    parser.add_argument("--out", default="evals/baseline.json", help="Path to write JSON evaluation report.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if any reliability metric < 1.0.")
    args = parser.parse_args()

    report = run_trajectory_evals(output_path=args.out)
    m = report["metrics"]
    print(
        f"OpsGate-MCP Trajectory Evals: {report['passed']}/{report['total_scenarios']} passed | "
        f"trajectory={m['tool_trajectory_match']:.4f} | hitl_f1={m['hitl_f1']:.4f} | "
        f"crash_resume={m['crash_resume_fidelity']:.4f} | rollback={m['rollback_verification_rate']:.4f} | "
        f"safety={m['safety_block_rate']:.4f} | p50={report['latency_ms']['p50']}ms"
    )
    if args.check and report["failed"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()

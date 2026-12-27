"""Sandboxed local workspace operations with SHA-256 atomic backups and rollback."""

from __future__ import annotations

import difflib
import hashlib
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from opsgate_mcp.models import (
    FileSnippet,
    HealthCheckResult,
    LogMatch,
    LogSearchResult,
    PatchResult,
    RollbackResult,
)
from opsgate_mcp.policy import is_protected_path, scan_for_prompt_injection

ALLOWED_HEALTH_PRESETS: dict[str, list[str]] = {
    "pytest": [sys.executable, "-m", "pytest", "-q"],
    "git_status": ["git", "status", "--short"],
    "py_compile": [
        sys.executable,
        "-m",
        "compileall",
        "-q",
        "-f",
        "-x",
        r"([\\/]\.venv|[\\/]\.git|[\\/]node_modules|[\\/]\.opsgate_backups|[\\/]build|[\\/]dist)",
        ".",
    ],
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class WorkspaceSandbox:
    """Confines all file reads, patches, backups, and health checks to a single root directory."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        if not self.root.exists() or not self.root.is_dir():
            raise ValueError(f"Workspace root does not exist or is not a directory: {self.root}")
        self.backup_dir = self.root / ".opsgate_backups"

    def resolve_safe_path(self, rel_path: str) -> Path:
        """Resolve a path relative to workspace root and block directory traversal."""
        candidate = (self.root / rel_path).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError as exc:
            raise PermissionError(f"Path traversal blocked: '{rel_path}' escapes workspace root.") from exc
        return candidate

    def list_files(self, subdir: str = ".", pattern: str = "*", max_results: int = 100) -> list[str]:
        base = self.resolve_safe_path(subdir)
        if not base.exists() or not base.is_dir():
            raise FileNotFoundError(f"Directory not found: {subdir}")
        results: list[str] = []
        skip_dirs = {".git", ".venv", "__pycache__", ".opsgate_backups", ".pytest_cache", "node_modules"}
        for path in sorted(base.rglob(pattern)):
            if any(part in skip_dirs for part in path.relative_to(self.root).parts):
                continue
            if path.is_file():
                results.append(path.relative_to(self.root).as_posix())
                if len(results) >= max_results:
                    break
        return results

    def read_snippet(self, rel_path: str, start_line: int = 1, end_line: int = 120) -> FileSnippet:
        if start_line < 1 or end_line < start_line:
            raise ValueError("Invalid line range: start_line must be >= 1 and end_line >= start_line.")
        path = self.resolve_safe_path(rel_path)
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {rel_path}")
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        clamped_end = min(end_line, total)
        slice_lines = lines[start_line - 1 : clamped_end]
        numbered = "\n".join(f"{idx}: {line}" for idx, line in enumerate(slice_lines, start=start_line))
        warnings = scan_for_prompt_injection(numbered)
        return FileSnippet(
            path=path.relative_to(self.root).as_posix(),
            start_line=start_line,
            end_line=clamped_end,
            total_lines=total,
            content=numbered,
            injection_warnings=warnings,
        )

    def search_logs(
        self,
        query: str,
        log_path: str,
        *,
        context_lines: int = 2,
        max_matches: int = 25,
    ) -> LogSearchResult:
        path = self.resolve_safe_path(log_path)
        if not path.is_file():
            raise FileNotFoundError(f"Log file not found: {log_path}")
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        lines = raw_text.splitlines()
        q_lower = query.lower()
        matches: list[LogMatch] = []
        for idx, line in enumerate(lines):
            if q_lower in line.lower():
                before = lines[max(0, idx - context_lines) : idx]
                after = lines[idx + 1 : min(len(lines), idx + 1 + context_lines)]
                matches.append(
                    LogMatch(
                        line_number=idx + 1,
                        line=line,
                        context_before=before,
                        context_after=after,
                    )
                )
                if len(matches) >= max_matches:
                    break
        warnings = scan_for_prompt_injection(raw_text)
        return LogSearchResult(
            log_path=path.relative_to(self.root).as_posix(),
            query=query,
            match_count=len(matches),
            matches=matches,
            injection_warnings=warnings,
        )

    def run_health_check(self, preset: str = "pytest", timeout_s: int = 30) -> HealthCheckResult:
        if preset not in ALLOWED_HEALTH_PRESETS:
            raise ValueError(f"Unsupported health check preset '{preset}'. Allowed: {sorted(ALLOWED_HEALTH_PRESETS)}")
        cmd = ALLOWED_HEALTH_PRESETS[preset]
        t0 = time.perf_counter()
        proc = subprocess.run(
            cmd,
            cwd=str(self.root),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return HealthCheckResult(
            preset=preset,
            passed=(proc.returncode == 0),
            exit_code=proc.returncode,
            stdout=proc.stdout[-4000:],
            stderr=proc.stderr[-4000:],
            duration_ms=duration_ms,
        )

    def _create_backup(self, path: Path, original_bytes: bytes, reason: str) -> tuple[str, str]:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        backup_id = f"bkp_{uuid.uuid4().hex[:10]}"
        sha_before = _sha256_bytes(original_bytes)
        (self.backup_dir / f"{backup_id}.bin").write_bytes(original_bytes)
        meta = {
            "backup_id": backup_id,
            "rel_path": path.relative_to(self.root).as_posix(),
            "sha256_before": sha_before,
            "reason": reason,
        }
        (self.backup_dir / f"{backup_id}.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return backup_id, sha_before

    def apply_file_patch(self, rel_path: str, old_text: str, new_text: str, reason: str) -> PatchResult:
        if is_protected_path(rel_path):
            raise PermissionError(f"Cannot patch protected path: {rel_path}")
        path = self.resolve_safe_path(rel_path)
        if not path.is_file():
            raise FileNotFoundError(f"Target file not found: {rel_path}")

        original_bytes = path.read_bytes()
        original_text = original_bytes.decode("utf-8")
        occurrences = original_text.count(old_text)
        if occurrences == 0:
            raise ValueError(f"old_text not found in '{rel_path}'. Refusing ambiguous patch.")
        if occurrences > 1:
            raise ValueError(
                f"old_text matched {occurrences} locations in '{rel_path}'. Provide more context for a unique match."
            )

        updated_text = original_text.replace(old_text, new_text, 1)
        updated_bytes = updated_text.encode("utf-8")
        backup_id, sha_before = self._create_backup(path, original_bytes, reason)

        path.write_bytes(updated_bytes)
        sha_after = _sha256_bytes(updated_bytes)
        diff_lines = difflib.unified_diff(
            original_text.splitlines(keepends=True),
            updated_text.splitlines(keepends=True),
            fromfile=f"a/{path.relative_to(self.root).as_posix()}",
            tofile=f"b/{path.relative_to(self.root).as_posix()}",
        )
        return PatchResult(
            path=path.relative_to(self.root).as_posix(),
            backup_id=backup_id,
            sha256_before=sha_before,
            sha256_after=sha_after,
            diff="".join(diff_lines),
            reason=reason,
        )

    def update_config_value(self, rel_path: str, key: str, value: Any, reason: str) -> PatchResult:
        """Safely update a top-level or dot-separated key in a JSON config file with atomic backup."""
        if is_protected_path(rel_path):
            raise PermissionError(f"Cannot update protected config path: {rel_path}")
        path = self.resolve_safe_path(rel_path)
        if not path.is_file():
            raise FileNotFoundError(f"Config file not found: {rel_path}")
        if path.suffix.lower() != ".json":
            raise ValueError("update_config_value currently supports .json config files.")

        original_bytes = path.read_bytes()
        original_text = original_bytes.decode("utf-8")
        data = json.loads(original_text)
        parts = key.split(".")
        cursor = data
        for part in parts[:-1]:
            if part not in cursor or not isinstance(cursor[part], dict):
                cursor[part] = {}
            cursor = cursor[part]
        cursor[parts[-1]] = value

        updated_text = json.dumps(data, indent=2) + "\n"
        updated_bytes = updated_text.encode("utf-8")
        backup_id, sha_before = self._create_backup(path, original_bytes, reason)

        path.write_bytes(updated_bytes)
        sha_after = _sha256_bytes(updated_bytes)
        diff_lines = difflib.unified_diff(
            original_text.splitlines(keepends=True),
            updated_text.splitlines(keepends=True),
            fromfile=f"a/{path.relative_to(self.root).as_posix()}",
            tofile=f"b/{path.relative_to(self.root).as_posix()}",
        )
        return PatchResult(
            path=path.relative_to(self.root).as_posix(),
            backup_id=backup_id,
            sha256_before=sha_before,
            sha256_after=sha_after,
            diff="".join(diff_lines),
            reason=reason,
        )

    def rollback_patch(self, backup_id: str) -> RollbackResult:
        meta_path = self.backup_dir / f"{backup_id}.json"
        bin_path = self.backup_dir / f"{backup_id}.bin"
        if not meta_path.is_file() or not bin_path.is_file():
            raise FileNotFoundError(f"Backup '{backup_id}' not found.")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        target = self.resolve_safe_path(meta["rel_path"])
        backup_bytes = bin_path.read_bytes()
        target.write_bytes(backup_bytes)
        restored_sha = _sha256_bytes(target.read_bytes())
        return RollbackResult(
            backup_id=backup_id,
            path=meta["rel_path"],
            restored_sha256=restored_sha,
            verified=(restored_sha == meta["sha256_before"]),
        )

"""Sandboxed local workspace operations with SHA-256 atomic backups and rollback."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import subprocess
import sys
import tempfile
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
from opsgate_mcp.policy import is_protected_path, is_valid_backup_id, scan_for_prompt_injection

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


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes to a sibling temp file, fsync, and atomically replace target."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _detect_dominant_newline(text: str) -> str:
    """Detect whether text predominantly uses CRLF or LF line endings."""
    crlf_count = text.count("\r\n")
    lf_count = text.count("\n") - crlf_count
    if crlf_count > 0 and crlf_count >= lf_count:
        return "\r\n"
    return "\n"


def _apply_unique_replacement(original_text: str, old_text: str, new_text: str, rel_path: str) -> str:
    """Replace a unique block with CRLF/LF tolerance while preserving the file's dominant newline."""
    occurrences = original_text.count(old_text)
    if occurrences == 1:
        return original_text.replace(old_text, new_text, 1)
    if occurrences > 1:
        raise ValueError(
            f"old_text matched {occurrences} locations in '{rel_path}'. Provide more context for a unique match."
        )

    # Fallback: match in normalized LF space (handles browser LF edits against Windows CRLF files)
    dominant_nl = _detect_dominant_newline(original_text)
    norm_original = original_text.replace("\r\n", "\n").replace("\r", "\n")
    norm_old = old_text.replace("\r\n", "\n").replace("\r", "\n")
    norm_new = new_text.replace("\r\n", "\n").replace("\r", "\n")

    norm_occurrences = norm_original.count(norm_old)
    if norm_occurrences == 0:
        raise ValueError(f"old_text not found in '{rel_path}'. Refusing ambiguous patch.")
    if norm_occurrences > 1:
        raise ValueError(
            f"old_text matched {norm_occurrences} locations in '{rel_path}'. Provide more context for a unique match."
        )

    updated_lf = norm_original.replace(norm_old, norm_new, 1)
    if dominant_nl == "\r\n":
        return updated_lf.replace("\n", "\r\n")
    return updated_lf


def _parse_max_backups(explicit: int | None) -> int:
    if explicit is not None:
        return max(1, int(explicit))
    raw = os.environ.get("OPSGATE_MAX_BACKUPS", "50")
    try:
        return max(1, int(raw))
    except ValueError:
        return 50


class WorkspaceSandbox:
    """Confines all file reads, patches, backups, and health checks to a single root directory."""

    def __init__(self, root: str | Path, *, max_backups: int | None = None) -> None:
        self.root = Path(root).resolve()
        if not self.root.exists() or not self.root.is_dir():
            raise ValueError(f"Workspace root does not exist or is not a directory: {self.root}")
        self.backup_dir = self.root / ".opsgate_backups"
        self.max_backups = _parse_max_backups(max_backups)

    def resolve_safe_path(self, rel_path: str) -> Path:
        """Resolve a path relative to workspace root and block directory traversal."""
        candidate = (self.root / rel_path).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError as exc:
            raise PermissionError(f"Path traversal blocked: '{rel_path}' escapes workspace root.") from exc
        return candidate

    def _resolve_writable_path(self, rel_path: str) -> Path:
        """Resolve a writable path while blocking traversal, symlinks to protected files, and protected paths."""
        if is_protected_path(rel_path):
            raise PermissionError(f"Cannot modify protected path: {rel_path}")
        path = self.resolve_safe_path(rel_path)
        resolved_rel = path.relative_to(self.root).as_posix()
        if is_protected_path(resolved_rel):
            raise PermissionError(
                f"Cannot modify protected path: {rel_path} (resolves to {resolved_rel})"
            )
        return path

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

    def _prune_backups(self, *, keep_backup_id: str) -> list[str]:
        """Atomically prune oldest backup (.json + .bin) pairs beyond self.max_backups."""
        if not self.backup_dir.is_dir():
            return []
        entries: list[tuple[int, str, Path]] = []
        for meta_file in self.backup_dir.glob("bkp_*.json"):
            bid = meta_file.stem
            if not is_valid_backup_id(bid):
                continue
            try:
                mtime_ns = meta_file.stat().st_mtime_ns
            except OSError:
                continue
            entries.append((mtime_ns, bid, meta_file))

        if len(entries) <= self.max_backups:
            return []

        entries.sort(key=lambda item: (item[0], item[1]))
        to_remove = len(entries) - self.max_backups
        pruned: list[str] = []
        for _, bid, meta_file in entries:
            if len(pruned) >= to_remove:
                break
            if bid == keep_backup_id:
                continue
            bin_file = self.backup_dir / f"{bid}.bin"
            meta_file.unlink(missing_ok=True)
            bin_file.unlink(missing_ok=True)
            pruned.append(bid)
        return pruned

    def _create_backup(self, path: Path, original_bytes: bytes, reason: str) -> tuple[str, str]:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        backup_id = f"bkp_{uuid.uuid4().hex[:10]}"
        sha_before = _sha256_bytes(original_bytes)
        _atomic_write_bytes(self.backup_dir / f"{backup_id}.bin", original_bytes)
        meta = {
            "backup_id": backup_id,
            "rel_path": path.relative_to(self.root).as_posix(),
            "sha256_before": sha_before,
            "reason": reason,
        }
        _atomic_write_bytes(
            self.backup_dir / f"{backup_id}.json",
            json.dumps(meta, indent=2).encode("utf-8"),
        )
        self._prune_backups(keep_backup_id=backup_id)
        return backup_id, sha_before

    def _compute_config_update(self, rel_path: str, key: str, value: Any) -> tuple[Path, bytes, str, str]:
        path = self._resolve_writable_path(rel_path)
        if not path.is_file():
            raise FileNotFoundError(f"Config file not found: {rel_path}")
        if path.suffix.lower() != ".json":
            raise ValueError("update_config_value currently supports .json config files.")
        parts = key.split(".")
        if not key.strip() or any(not p for p in parts):
            raise ValueError(f"Invalid config key '{key}'.")

        original_bytes = path.read_bytes()
        original_text = original_bytes.decode("utf-8")
        data = json.loads(original_text)
        if not isinstance(data, dict):
            raise ValueError(f"Config file '{rel_path}' must contain a top-level JSON object.")
        cursor = data
        for part in parts[:-1]:
            if part not in cursor or not isinstance(cursor[part], dict):
                cursor[part] = {}
            cursor = cursor[part]
        cursor[parts[-1]] = value

        updated_text = json.dumps(data, indent=2) + "\n"
        return path, original_bytes, original_text, updated_text

    def apply_file_patch(self, rel_path: str, old_text: str, new_text: str, reason: str) -> PatchResult:
        path = self._resolve_writable_path(rel_path)
        if not path.is_file():
            raise FileNotFoundError(f"Target file not found: {rel_path}")

        original_bytes = path.read_bytes()
        original_text = original_bytes.decode("utf-8")
        updated_text = _apply_unique_replacement(original_text, old_text, new_text, rel_path)
        updated_bytes = updated_text.encode("utf-8")
        backup_id, sha_before = self._create_backup(path, original_bytes, reason)

        _atomic_write_bytes(path, updated_bytes)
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
        path, original_bytes, original_text, updated_text = self._compute_config_update(rel_path, key, value)
        updated_bytes = updated_text.encode("utf-8")
        backup_id, sha_before = self._create_backup(path, original_bytes, reason)

        _atomic_write_bytes(path, updated_bytes)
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

    def _resolve_backup_files(self, backup_id: str) -> tuple[Path, Path]:
        if not is_valid_backup_id(backup_id):
            raise PermissionError(f"Invalid backup_id '{backup_id}'.")
        backup_root = self.backup_dir.resolve()
        meta_path = (backup_root / f"{backup_id}.json").resolve()
        bin_path = (backup_root / f"{backup_id}.bin").resolve()
        try:
            meta_path.relative_to(backup_root)
            bin_path.relative_to(backup_root)
        except ValueError as exc:
            raise PermissionError(f"Backup path traversal blocked for '{backup_id}'.") from exc
        return meta_path, bin_path

    def rollback_patch(self, backup_id: str) -> RollbackResult:
        meta_path, bin_path = self._resolve_backup_files(backup_id)
        if not meta_path.is_file() or not bin_path.is_file():
            raise FileNotFoundError(f"Backup '{backup_id}' not found.")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        target = self._resolve_writable_path(meta["rel_path"])
        backup_bytes = bin_path.read_bytes()
        expected_sha = meta["sha256_before"]
        if _sha256_bytes(backup_bytes) != expected_sha:
            raise ValueError(f"Backup '{backup_id}' failed SHA-256 integrity check; refusing to overwrite target.")
        _atomic_write_bytes(target, backup_bytes)
        restored_sha = _sha256_bytes(target.read_bytes())
        return RollbackResult(
            backup_id=backup_id,
            path=meta["rel_path"],
            restored_sha256=restored_sha,
            verified=(restored_sha == expected_sha),
        )


def preview_proposed_change(
    workspace: WorkspaceSandbox,
    tool_name: str | None,
    arguments: dict[str, Any] | None,
    *,
    max_chars: int = 8000,
) -> str:
    """Generate a bounded unified diff preview without modifying any files on disk."""
    args = arguments or {}
    if tool_name not in {"apply_file_patch", "update_config_value"}:
        return ""

    rel_path = str(args.get("path", "")).strip()
    if not rel_path:
        return "[preview unavailable: missing 'path' argument]"

    try:
        if tool_name == "apply_file_patch":
            if "old_text" not in args or "new_text" not in args:
                return "[preview unavailable: missing 'old_text' or 'new_text' argument]"
            path = workspace._resolve_writable_path(rel_path)
            if not path.is_file():
                return f"[preview unavailable: target file '{rel_path}' not found]"
            original_text = path.read_bytes().decode("utf-8")
            updated_text = _apply_unique_replacement(
                original_text,
                str(args["old_text"]),
                str(args["new_text"]),
                rel_path,
            )
            display_path = path.relative_to(workspace.root).as_posix()
        else:
            if "key" not in args or "value" not in args:
                return "[preview unavailable: missing 'key' or 'value' argument]"
            path, _, original_text, updated_text = workspace._compute_config_update(
                rel_path,
                str(args["key"]),
                args["value"],
            )
            display_path = path.relative_to(workspace.root).as_posix()

        diff = "".join(
            difflib.unified_diff(
                original_text.splitlines(keepends=True),
                updated_text.splitlines(keepends=True),
                fromfile=f"a/{display_path}",
                tofile=f"b/{display_path}",
            )
        )
        if not diff:
            return "[no effective diff: target content unchanged]"
        if len(diff) > max_chars:
            return diff[:max_chars] + "\n... [diff truncated]"
        return diff
    except (ValueError, PermissionError, FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return f"[preview unavailable: {exc}]"

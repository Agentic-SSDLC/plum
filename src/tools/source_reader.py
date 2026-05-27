from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

MAX_FILE_SIZE = 50_000
MAX_GREP_RESULTS = 50
_GLOB_PATTERN = re.compile(r"^\*?\.[a-zA-Z0-9]{1,10}$")


def _repo_path() -> Path:
    return Path(os.environ["SOURCE_REPO_PATH"]).resolve()


def _safe_resolve(relative_path: str) -> Path | None:
    """Resolve path relative to repo root, blocking traversal."""
    repo = _repo_path()
    resolved = (repo / relative_path).resolve()
    if not str(resolved).startswith(str(repo)):
        return None
    return resolved


def read_source_file(path: str) -> str:
    resolved = _safe_resolve(path)
    if resolved is None:
        return json.dumps({"error": f"Path traversal blocked: {path}"})
    if not resolved.exists():
        return json.dumps({"error": f"File not found: {path}"})
    if not resolved.is_file():
        return json.dumps({"error": f"Not a file: {path}"})

    try:
        content = resolved.read_text(errors="replace")
    except Exception as e:
        return json.dumps({"error": f"Read failed: {e}"})

    if len(content) > MAX_FILE_SIZE:
        content = content[:MAX_FILE_SIZE] + f"\n[TRUNCATED — {len(content)} bytes total]"

    lines = content.split("\n")
    numbered = [f"{i+1:4d} | {line}" for i, line in enumerate(lines)]
    return "\n".join(numbered)


def search_source(pattern: str, file_glob: str = "") -> str:
    if file_glob and not _GLOB_PATTERN.match(file_glob):
        return json.dumps({"error": f"Invalid file_glob: {file_glob!r} — use *.ext format (e.g., *.py, *.go)"})

    repo = _repo_path()
    cmd = ["grep", "-rn", "--include=*.py", "--include=*.go",
           "--include=*.js", "--include=*.ts",
           "--include=*.jsx", "--include=*.tsx", "--include=*.html",
           "--include=*.json", "--include=*.yaml", "--include=*.yml",
           "--include=*.toml", "--include=*.cfg", "--include=*.ini",
           "--include=*.java", "--include=*.rb", "--include=*.php",
           "--include=*.c", "--include=*.cpp", "--include=*.h",
           "--include=*.rs", "--include=*.cs",
           "-E", pattern]

    if file_glob:
        cmd = ["grep", "-rn", f"--include={file_glob}", "-E", pattern]

    cmd.append(str(repo))

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
            cwd=str(repo),
        )
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "Search timed out after 10s"})
    except Exception as e:
        return json.dumps({"error": f"Search failed: {e}"})

    output_lines = result.stdout.strip().split("\n") if result.stdout.strip() else []

    # Make paths relative to repo
    relative_lines = []
    repo_str = str(repo) + "/"
    for line in output_lines[:MAX_GREP_RESULTS]:
        if line.startswith(repo_str):
            line = line[len(repo_str):]
        relative_lines.append(line)

    truncated = len(output_lines) > MAX_GREP_RESULTS

    return json.dumps({
        "matches": relative_lines,
        "total": len(output_lines),
        "truncated": truncated,
    }, indent=2)


def list_source_files(directory: str = "") -> str:
    resolved = _safe_resolve(directory) if directory else _repo_path()
    if resolved is None:
        return json.dumps({"error": f"Path traversal blocked: {directory}"})
    if not resolved.exists():
        return json.dumps({"error": f"Directory not found: {directory}"})
    if not resolved.is_dir():
        return json.dumps({"error": f"Not a directory: {directory}"})

    repo = _repo_path()
    entries = []
    try:
        for item in sorted(resolved.iterdir()):
            if item.name.startswith("."):
                continue
            if item.is_symlink():
                link_target = item.resolve()
                if not str(link_target).startswith(str(repo)):
                    continue
            rel = str(item.relative_to(repo))
            entry_type = "dir" if item.is_dir() else "file"
            entries.append({"path": rel, "type": entry_type})
    except PermissionError:
        return json.dumps({"error": f"Permission denied: {directory}"})

    return json.dumps(entries, indent=2)

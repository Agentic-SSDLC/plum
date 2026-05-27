from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from src.tools.source_reader import (
    MAX_FILE_SIZE,
    MAX_GREP_RESULTS,
    _safe_resolve,
    list_source_files,
    read_source_file,
    search_source,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def fake_repo(tmp_path, monkeypatch):
    """Create a minimal fake source repo and point SOURCE_REPO_PATH at it."""
    monkeypatch.setenv("SOURCE_REPO_PATH", str(tmp_path))
    return tmp_path


# ---------------------------------------------------------------------------
# TestSafeResolve
# ---------------------------------------------------------------------------


class TestSafeResolve:
    def test_normal_path_resolves_within_repo(self, fake_repo):
        (fake_repo / "src").mkdir()
        target = fake_repo / "src" / "app.py"
        target.touch()
        result = _safe_resolve("src/app.py")
        assert result is not None
        assert result == target.resolve()

    def test_traversal_returns_none(self, fake_repo):
        result = _safe_resolve("../../etc/passwd")
        assert result is None

    def test_absolute_path_outside_repo_returns_none(self, fake_repo):
        result = _safe_resolve("/etc/passwd")
        assert result is None


# ---------------------------------------------------------------------------
# TestReadSourceFile
# ---------------------------------------------------------------------------


class TestReadSourceFile:
    def test_reads_file_with_line_numbers(self, fake_repo):
        (fake_repo / "hello.py").write_text("print('hi')\nprint('bye')\n")
        result = read_source_file("hello.py")
        assert "   1 | print('hi')" in result
        assert "   2 | print('bye')" in result

    def test_large_file_truncated(self, fake_repo):
        big_content = "x" * (MAX_FILE_SIZE + 500)
        (fake_repo / "big.txt").write_text(big_content)
        result = read_source_file("big.txt")
        assert "[TRUNCATED" in result

    def test_file_not_found_returns_error_json(self, fake_repo):
        result = read_source_file("no_such_file.py")
        parsed = json.loads(result)
        assert "error" in parsed
        assert "not found" in parsed["error"].lower()

    def test_directory_path_returns_error(self, fake_repo):
        (fake_repo / "subdir").mkdir()
        result = read_source_file("subdir")
        parsed = json.loads(result)
        assert "error" in parsed
        assert "not a file" in parsed["error"].lower()

    def test_traversal_returns_error(self, fake_repo):
        result = read_source_file("../../etc/passwd")
        parsed = json.loads(result)
        assert "error" in parsed
        assert "traversal" in parsed["error"].lower()


# ---------------------------------------------------------------------------
# TestSearchSource
# ---------------------------------------------------------------------------


class TestSearchSource:
    def test_returns_grep_results(self, fake_repo):
        repo_str = str(fake_repo)
        stdout = (
            f"{repo_str}/src/a.py:10:match_one\n"
            f"{repo_str}/src/b.py:20:match_two\n"
        )
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=stdout, stderr=""
        )
        with patch("src.tools.source_reader.subprocess.run", return_value=completed):
            result = search_source("match")

        parsed = json.loads(result)
        assert parsed["total"] == 2
        assert parsed["truncated"] is False
        assert "src/a.py:10:match_one" in parsed["matches"]
        assert "src/b.py:20:match_two" in parsed["matches"]

    def test_max_results_cap_truncated(self, fake_repo):
        repo_str = str(fake_repo)
        lines = [
            f"{repo_str}/f.py:{i}:line{i}" for i in range(MAX_GREP_RESULTS + 10)
        ]
        stdout = "\n".join(lines)
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=stdout, stderr=""
        )
        with patch("src.tools.source_reader.subprocess.run", return_value=completed):
            result = search_source("line")

        parsed = json.loads(result)
        assert parsed["truncated"] is True
        assert len(parsed["matches"]) == MAX_GREP_RESULTS
        assert parsed["total"] == MAX_GREP_RESULTS + 10

    def test_valid_glob_override(self, fake_repo):
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        with patch("src.tools.source_reader.subprocess.run", return_value=completed) as mock_run:
            search_source("pattern", file_glob="*.go")

        call_args = mock_run.call_args[0][0]
        assert "--include=*.go" in call_args
        # Should NOT contain the default includes when glob is overridden
        assert "--include=*.py" not in call_args

    def test_invalid_glob_returns_error(self, fake_repo):
        result = search_source("pattern", file_glob="../../bad")
        parsed = json.loads(result)
        assert "error" in parsed
        assert "invalid" in parsed["error"].lower()

    def test_timeout_error(self, fake_repo):
        with patch(
            "src.tools.source_reader.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="grep", timeout=10),
        ):
            result = search_source("pattern")

        parsed = json.loads(result)
        assert "error" in parsed
        assert "timed out" in parsed["error"].lower()


# ---------------------------------------------------------------------------
# TestListSourceFiles
# ---------------------------------------------------------------------------


class TestListSourceFiles:
    def test_lists_files_with_type(self, fake_repo):
        (fake_repo / "app.py").touch()
        (fake_repo / "lib").mkdir()
        result = list_source_files("")
        parsed = json.loads(result)
        names = {e["path"] for e in parsed}
        assert "app.py" in names
        assert "lib" in names
        types = {e["path"]: e["type"] for e in parsed}
        assert types["app.py"] == "file"
        assert types["lib"] == "dir"

    def test_skips_dotfiles(self, fake_repo):
        (fake_repo / ".hidden").touch()
        (fake_repo / "visible.py").touch()
        result = list_source_files("")
        parsed = json.loads(result)
        names = {e["path"] for e in parsed}
        assert ".hidden" not in names
        assert "visible.py" in names

    def test_traversal_blocked(self, fake_repo):
        result = list_source_files("../../etc")
        parsed = json.loads(result)
        assert "error" in parsed
        assert "traversal" in parsed["error"].lower()

    def test_nonexistent_directory_error(self, fake_repo):
        result = list_source_files("no_such_dir")
        parsed = json.loads(result)
        assert "error" in parsed
        assert "not found" in parsed["error"].lower()

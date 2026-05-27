"""Unit tests for src.tools.results_store."""

from __future__ import annotations

import json

import pytest

from src.tools.results_store import (
    MAX_LOG_SIZE,
    MAX_WRITE_SIZE,
    _check_size,
    _safe_audit_unit,
    append_log,
    list_completed_validations,
    read_finding_report,
    read_validation_result,
    write_dast_report,
    write_dast_sarif,
    write_finding_log,
    write_finding_report,
    write_summary,
    write_validation_result,
)


# ---------------------------------------------------------------------------
# 1. _safe_audit_unit
# ---------------------------------------------------------------------------
class TestSafeAuditUnit:
    @pytest.mark.parametrize("au", ["AU-001", "AU-999", "AU-1-2"])
    def test_valid_patterns(self, au):
        assert _safe_audit_unit(au) == au

    @pytest.mark.parametrize("au", ["bad", "AU-", "../evil", "au-001", "AU-", "AU-12345", ""])
    def test_invalid_patterns(self, au):
        with pytest.raises(ValueError, match="Invalid audit_unit"):
            _safe_audit_unit(au)


# ---------------------------------------------------------------------------
# 2. _check_size
# ---------------------------------------------------------------------------
class TestCheckSize:
    def test_under_limit_returns_none(self):
        assert _check_size("x" * (MAX_WRITE_SIZE - 1), "test") is None

    def test_over_limit_returns_error_json(self):
        result = _check_size("x" * (MAX_WRITE_SIZE + 1), "test")
        assert result is not None
        data = json.loads(result)
        assert "error" in data
        assert "exceeds" in data["error"]

    def test_exact_limit_returns_none(self):
        assert _check_size("x" * MAX_WRITE_SIZE, "test") is None


# ---------------------------------------------------------------------------
# 3. write_validation_result
# ---------------------------------------------------------------------------
class TestWriteValidationResult:
    def test_writes_json_file(self, output_dir):
        payload = json.dumps({"audit_unit": "AU-001", "verdict": "confirmed"})
        result = json.loads(write_validation_result(payload))
        assert result["status"] == "ok"

        path = output_dir / "json" / "validation-AU-001.json"
        assert path.exists()
        written = json.loads(path.read_text())
        assert written["audit_unit"] == "AU-001"
        assert written["verdict"] == "confirmed"

    def test_invalid_json_returns_error(self, output_dir):
        result = json.loads(write_validation_result("{not json"))
        assert "error" in result
        assert "Invalid JSON" in result["error"]

    def test_invalid_au_raises(self, output_dir):
        payload = json.dumps({"audit_unit": "../evil", "verdict": "confirmed"})
        with pytest.raises(ValueError, match="Invalid audit_unit"):
            write_validation_result(payload)

    def test_oversized_returns_error(self, output_dir):
        big = json.dumps({"audit_unit": "AU-001", "data": "x" * (MAX_WRITE_SIZE + 1)})
        result = json.loads(write_validation_result(big))
        assert "error" in result
        assert "exceeds" in result["error"]


# ---------------------------------------------------------------------------
# 4. write_finding_report
# ---------------------------------------------------------------------------
class TestWriteFindingReport:
    def test_writes_markdown_file(self, output_dir):
        md = "# Finding AU-001\nSome details here."
        result = json.loads(write_finding_report("AU-001", md))
        assert result["status"] == "ok"

        path = output_dir / "md" / "validation-AU-001.md"
        assert path.exists()
        assert path.read_text() == md

    def test_content_preserved(self, output_dir):
        md = "Special chars: <>&\"'\nLine 2\n"
        write_finding_report("AU-999", md)
        assert (output_dir / "md" / "validation-AU-999.md").read_text() == md

    def test_invalid_au_raises(self, output_dir):
        with pytest.raises(ValueError, match="Invalid audit_unit"):
            write_finding_report("bad", "content")


# ---------------------------------------------------------------------------
# 5. write_dast_report
# ---------------------------------------------------------------------------
class TestWriteDastReport:
    def test_writes_validation_summary_md(self, output_dir):
        md = "# DAST Summary\nAll clear."
        result = json.loads(write_dast_report(md))
        assert result["status"] == "ok"
        assert (output_dir / "validation_summary.md").read_text() == md

    def test_oversized_returns_error(self, output_dir):
        big = "x" * (MAX_WRITE_SIZE + 1)
        result = json.loads(write_dast_report(big))
        assert "error" in result


# ---------------------------------------------------------------------------
# 6. write_dast_sarif
# ---------------------------------------------------------------------------
class TestWriteDastSarif:
    def _sample_results(self):
        return [
            {
                "finding_id": "F-001",
                "audit_unit": "AU-001",
                "summary": "XSS in login",
                "severity": "Critical",
                "verdict": "confirmed",
                "confidence": 95,
            },
            {
                "finding_id": "F-002",
                "audit_unit": "AU-002",
                "summary": "Info disclosure",
                "severity": "Medium",
                "verdict": "confirmed",
                "confidence": 80,
            },
            {
                "finding_id": "F-003",
                "audit_unit": "AU-003",
                "summary": "Not real",
                "severity": "High",
                "verdict": "false_positive",
                "confidence": 30,
            },
            {
                "finding_id": "F-004",
                "audit_unit": "AU-004",
                "summary": "Low sev",
                "severity": "Low",
                "verdict": "confirmed",
                "confidence": 70,
            },
        ]

    def test_valid_sarif_structure(self, output_dir):
        result = json.loads(write_dast_sarif(json.dumps(self._sample_results())))
        assert result["status"] == "ok"

        sarif = json.loads((output_dir / "validation_summary.sarif").read_text())
        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif
        assert len(sarif["runs"]) == 1

    def test_only_confirmed_included(self, output_dir):
        result = json.loads(write_dast_sarif(json.dumps(self._sample_results())))
        assert result["confirmed_count"] == 3

        sarif = json.loads((output_dir / "validation_summary.sarif").read_text())
        run = sarif["runs"][0]
        assert len(run["results"]) == 3
        for r in run["results"]:
            assert r["properties"]["verdict"] == "confirmed"

    def test_severity_mapping(self, output_dir):
        write_dast_sarif(json.dumps(self._sample_results()))
        sarif = json.loads((output_dir / "validation_summary.sarif").read_text())
        results = sarif["runs"][0]["results"]

        levels = {r["ruleId"]: r["level"] for r in results}
        assert levels["F-001"] == "error"       # Critical -> error
        assert levels["F-002"] == "warning"      # Medium -> warning
        assert levels["F-004"] == "note"         # Low -> note

    def test_invalid_json_returns_error(self, output_dir):
        result = json.loads(write_dast_sarif("{bad"))
        assert "error" in result
        assert "Invalid JSON" in result["error"]


# ---------------------------------------------------------------------------
# 7. write_summary
# ---------------------------------------------------------------------------
class TestWriteSummary:
    def test_writes_validation_summary_json(self, output_dir):
        payload = json.dumps({"total": 5, "confirmed": 2})
        result = json.loads(write_summary(payload))
        assert result["status"] == "ok"

        written = json.loads((output_dir / "validation_summary.json").read_text())
        assert written["total"] == 5

    def test_invalid_json_returns_error(self, output_dir):
        result = json.loads(write_summary("not json"))
        assert "error" in result


# ---------------------------------------------------------------------------
# 8. append_log
# ---------------------------------------------------------------------------
class TestAppendLog:
    def test_timestamped_entry(self, output_dir):
        append_log("hello world")
        content = (output_dir / "validation-log.txt").read_text()
        # timestamp format: [2026-06-24T...]
        assert content.startswith("[")
        assert "hello world" in content

    def test_multiple_appends_not_overwrite(self, output_dir):
        append_log("first")
        append_log("second")
        content = (output_dir / "validation-log.txt").read_text()
        assert "first" in content
        assert "second" in content
        lines = content.strip().split("\n")
        assert len(lines) == 2

    def test_5mb_limit(self, output_dir):
        log_path = output_dir / "validation-log.txt"
        log_path.write_text("x" * (MAX_LOG_SIZE + 1))
        result = json.loads(append_log("should fail"))
        assert "error" in result
        assert "limit" in result["error"]


# ---------------------------------------------------------------------------
# 9. write_finding_log
# ---------------------------------------------------------------------------
class TestWriteFindingLog:
    def test_writes_to_logs_dir(self, output_dir):
        result = json.loads(write_finding_log("AU-001", "some log content"))
        assert result["status"] == "ok"

        path = output_dir / "logs" / "AU-001.log"
        assert path.exists()
        assert path.read_text() == "some log content"

    def test_invalid_au_raises(self, output_dir):
        with pytest.raises(ValueError, match="Invalid audit_unit"):
            write_finding_log("bad", "content")


# ---------------------------------------------------------------------------
# 10. read_validation_result
# ---------------------------------------------------------------------------
class TestReadValidationResult:
    def test_reads_existing_file(self, output_dir):
        payload = {"audit_unit": "AU-001", "verdict": "confirmed"}
        (output_dir / "json").mkdir(exist_ok=True)
        (output_dir / "json" / "validation-AU-001.json").write_text(json.dumps(payload))

        content = read_validation_result("AU-001")
        data = json.loads(content)
        assert data["audit_unit"] == "AU-001"

    def test_missing_result_returns_error(self, output_dir):
        result = json.loads(read_validation_result("AU-999"))
        assert "error" in result
        assert "No validation result found" in result["error"]


# ---------------------------------------------------------------------------
# 11. list_completed_validations
# ---------------------------------------------------------------------------
class TestListCompletedValidations:
    def test_scans_json_dir(self, output_dir):
        jdir = output_dir / "json"
        jdir.mkdir(exist_ok=True)
        for au in ["AU-001", "AU-002"]:
            (jdir / f"validation-{au}.json").write_text(
                json.dumps({"audit_unit": au, "verdict": "confirmed", "finding_id": f"F-{au}"})
            )
        result = json.loads(list_completed_validations())
        assert result["count"] == 2
        units = [c["audit_unit"] for c in result["completed"]]
        assert "AU-001" in units
        assert "AU-002" in units

    def test_empty_dir_returns_empty_list(self, output_dir):
        result = json.loads(list_completed_validations())
        assert result["count"] == 0
        assert result["completed"] == []


# ---------------------------------------------------------------------------
# 12. read_finding_report
# ---------------------------------------------------------------------------
class TestReadFindingReport:
    def test_reads_existing_md(self, output_dir):
        mdir = output_dir / "md"
        mdir.mkdir(exist_ok=True)
        md_content = "# Report\nDetails here."
        (mdir / "validation-AU-001.md").write_text(md_content)

        content = read_finding_report("AU-001")
        assert content == md_content

    def test_missing_returns_error(self, output_dir):
        result = json.loads(read_finding_report("AU-999"))
        assert "error" in result
        assert "No finding report found" in result["error"]

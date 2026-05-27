from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.tools.neon_reader import (
    _extract_endpoints_from_api_spec,
    _extract_exploit_hints,
    get_test_target,
    list_test_targets,
    read_findings_sarif,
)


class TestReadFindingsSarif:
    def test_parses_findings(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        raw = read_findings_sarif(neon_results_dir)
        findings = json.loads(raw)
        assert isinstance(findings, list)
        assert len(findings) == 3

    def test_correct_field_extraction(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        findings = json.loads(read_findings_sarif(neon_results_dir))
        f = findings[0]
        assert f["finding_id"] == "AU-001"
        assert f["audit_unit"] == "AU-001"
        assert f["severity"] == "Critical"
        assert f["title"] == "SQL Injection in Login"

    def test_severity_mapping_error_to_critical(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        findings = json.loads(read_findings_sarif(neon_results_dir))
        au001 = [f for f in findings if f["finding_id"] == "AU-001"][0]
        # AU-001 has properties.severity = "Critical" which takes precedence,
        # but the level is "error" which also maps to "Critical"
        assert au001["severity"] == "Critical"

    def test_severity_mapping_warning_to_medium(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        findings = json.loads(read_findings_sarif(neon_results_dir))
        au002 = [f for f in findings if f["finding_id"] == "AU-002"][0]
        assert au002["severity"] == "Medium"

    def test_severity_mapping_note_to_low(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        findings = json.loads(read_findings_sarif(neon_results_dir))
        au003 = [f for f in findings if f["finding_id"] == "AU-003"][0]
        assert au003["severity"] == "Low"

    def test_missing_file_error(self, tmp_path, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(tmp_path))
        raw = read_findings_sarif(tmp_path)
        result = json.loads(raw)
        assert "error" in result
        assert "findings.sarif not found" in result["error"]


class TestExtractEndpointsFromApiSpec:
    def test_heading_pattern(self):
        spec = '#### `GET /api/v1/users`\nReturns users.\n#### `POST /api/v1/login`\nLogin.\n'
        eps = _extract_endpoints_from_api_spec(spec)
        methods = [(e["method"], e["path"]) for e in eps]
        assert ("GET", "/api/v1/users") in methods
        assert ("POST", "/api/v1/login") in methods

    def test_table_method_first(self):
        spec = "| GET | `/api/v1/items` | List items |\n| POST | `/api/v1/items` | Create item |\n"
        eps = _extract_endpoints_from_api_spec(spec)
        methods = [(e["method"], e["path"]) for e in eps]
        assert ("GET", "/api/v1/items") in methods
        assert ("POST", "/api/v1/items") in methods

    def test_table_path_first(self):
        spec = "| `/api/v1/admin` | POST | admin |\n| `/api/v1/admin/settings` | GET | admin |\n"
        eps = _extract_endpoints_from_api_spec(spec)
        methods = [(e["method"], e["path"]) for e in eps]
        assert ("POST", "/api/v1/admin") in methods
        assert ("GET", "/api/v1/admin/settings") in methods

    def test_wildcard_expands(self):
        spec = "| `/api/v1/health` | * | none |\n"
        eps = _extract_endpoints_from_api_spec(spec)
        methods = [(e["method"], e["path"]) for e in eps]
        assert ("GET", "/api/v1/health") in methods
        assert ("POST", "/api/v1/health") in methods
        assert ("PUT", "/api/v1/health") in methods
        assert ("DELETE", "/api/v1/health") in methods

    def test_dedup(self):
        spec = (
            '#### `GET /api/v1/login`\nLogin form.\n'
            "| GET | `/api/v1/login` | Login form |\n"
        )
        eps = _extract_endpoints_from_api_spec(spec)
        get_login = [e for e in eps if e["method"] == "GET" and e["path"] == "/api/v1/login"]
        assert len(get_login) == 1

    def test_empty_spec(self):
        eps = _extract_endpoints_from_api_spec("")
        assert eps == []


class TestExtractExploitHints:
    def test_keyword_lines_captured(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        report = (neon_results_dir / "findings-report.md").read_text()
        hints = _extract_exploit_hints(report, "AU-001")
        assert "exploit" in hints.lower() or "payload" in hints.lower() or "curl" in hints.lower()

    def test_code_blocks_captured(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        report = (neon_results_dir / "findings-report.md").read_text()
        hints = _extract_exploit_hints(report, "AU-001")
        assert "```" in hints or "curl" in hints

    def test_no_hints_returns_default(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        hints = _extract_exploit_hints("No relevant content here.", "AU-999")
        assert hints == "No specific exploit hints extracted"


class TestListTestTargets:
    def test_returns_index_with_total_and_findings(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        raw = list_test_targets(neon_results_dir)
        result = json.loads(raw)
        assert "total" in result
        assert "findings" in result
        assert result["total"] == 3
        assert len(result["findings"]) == 3

    def test_sorted_by_severity_critical_first(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        result = json.loads(list_test_targets(neon_results_dir))
        findings = result["findings"]
        assert findings[0]["severity"] == "Critical"
        assert findings[-1]["severity"] == "Low"

    def test_index_entry_fields(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        result = json.loads(list_test_targets(neon_results_dir))
        entry = result["findings"][0]
        assert set(entry.keys()) == {"audit_unit", "finding_id", "severity", "title"}


class TestGetTestTarget:
    def test_returns_test_target_shape(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        raw = get_test_target("AU-001", neon_results_dir)
        target = json.loads(raw)
        expected_keys = {
            "finding_id", "audit_unit", "severity", "title",
            "description", "endpoints", "hypothesis_seeds",
            "exploit_hints", "source_locations",
        }
        assert set(target.keys()) == expected_keys
        assert target["finding_id"] == "AU-001"
        assert target["audit_unit"] == "AU-001"
        assert target["severity"] == "Critical"

    def test_unknown_au_returns_error(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        raw = get_test_target("AU-999", neon_results_dir)
        result = json.loads(raw)
        assert "error" in result
        assert "AU-999" in result["error"]

    def test_includes_hypothesis_seeds_from_audit_plan(self, neon_results_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        # Rewrite the audit-plan.json to use "audit_units" key which the code expects
        plan = {
            "audit_units": [
                {
                    "id": "AU-001",
                    "name": "SQL Injection in Login",
                    "hypothesis_seeds": ["Try ' OR 1=1--", "Test UNION SELECT"],
                },
                {
                    "id": "AU-002",
                    "name": "CORS Misconfiguration",
                    "hypothesis_seeds": ["Send Origin: evil.com", "Check credentials flag"],
                },
            ]
        }
        (neon_results_dir / "audit-plan.json").write_text(json.dumps(plan))
        raw = get_test_target("AU-001", neon_results_dir)
        target = json.loads(raw)
        assert target["hypothesis_seeds"] == ["Try ' OR 1=1--", "Test UNION SELECT"]

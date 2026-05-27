from __future__ import annotations

import json
from datetime import timedelta
from unittest.mock import MagicMock

import httpx

from src.tools.http_client import http_request
from src.tools.neon_reader import list_test_targets
from src.tools.results_store import (
    list_completed_validations,
    write_dast_sarif,
    write_validation_result,
)


def _mock_response(status_code=200, text="OK"):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.headers = {}
    resp.text = text
    resp.content = text.encode()
    resp.elapsed = timedelta(seconds=0.05)
    resp.cookies = {}
    return resp


class TestEndToEnd:
    def test_read_findings_validate_and_report(self, neon_results_dir, output_dir, monkeypatch):
        monkeypatch.setenv("NEON_RESULTS_PATH", str(neon_results_dir))
        monkeypatch.setenv("TARGET_URL", "https://app.example.com")
        monkeypatch.setenv("PLUM_SCOPE_INCLUDE", "*.example.com")

        mock_client = MagicMock()
        mock_client.request.return_value = _mock_response(200, "OK")
        mock_client.__enter__ = lambda self: mock_client
        mock_client.__exit__ = MagicMock(return_value=False)
        monkeypatch.setattr("src.tools.http_client.httpx.Client", lambda **kwargs: mock_client)

        targets = json.loads(list_test_targets())
        assert targets["total"] > 0

        first = targets["findings"][0]
        result = json.loads(http_request("GET", "/", audit_unit=first["audit_unit"]))
        assert result["status_code"] == 200

        validation = json.dumps({
            "finding_id": first["finding_id"],
            "audit_unit": first["audit_unit"],
            "verdict": "confirmed",
            "confidence": 0.95,
            "dast_severity": "Critical",
            "evidence": [],
            "steps": [],
            "requests_made": 1,
            "summary": "Test validation",
        })
        write_result = json.loads(write_validation_result(validation))
        assert write_result["status"] == "ok"

        completed = json.loads(list_completed_validations())
        assert completed["count"] == 1
        assert completed["completed"][0]["audit_unit"] == first["audit_unit"]

    def test_sarif_generation(self, output_dir, monkeypatch):
        results = json.dumps([
            {
                "finding_id": "F-001",
                "audit_unit": "AU-001",
                "verdict": "confirmed",
                "confidence": 0.95,
                "dast_severity": "Critical",
                "summary": "SQL injection confirmed",
            },
            {
                "finding_id": "F-002",
                "audit_unit": "AU-002",
                "verdict": "refuted",
                "confidence": 0.9,
                "dast_severity": "None",
                "summary": "Not exploitable",
            },
        ])

        result = json.loads(write_dast_sarif(results))
        assert result["status"] == "ok"
        assert result["confirmed_count"] == 1

        sarif_path = output_dir / "validation_summary.sarif"
        sarif = json.loads(sarif_path.read_text())
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) == 1

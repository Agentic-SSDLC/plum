from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from src.models.schemas import (
    DastReport,
    Evidence,
    HttpRequest,
    HttpResponse,
    TestStep as StepModel,
    TestTarget as TargetModel,
    ValidationResult,
)


class TestTargetModel:
    def test_create_minimal(self):
        t = TargetModel(
            finding_id="F-001",
            audit_unit="AU-001",
            severity="Critical",
            title="SQL Injection",
            description="desc",
            endpoints=[],
            hypothesis_seeds=[],
            exploit_hints="",
            source_locations=[],
        )
        assert t.finding_id == "F-001"
        assert t.audit_unit == "AU-001"

    def test_model_dump_roundtrip(self):
        t = TargetModel(
            finding_id="F-001",
            audit_unit="AU-001",
            severity="Medium",
            title="XSS",
            description="d",
            endpoints=["/api"],
            hypothesis_seeds=["try <script>"],
            exploit_hints="inject into search",
            source_locations=["src/app.py:10"],
        )
        d = t.model_dump()
        t2 = TargetModel(**d)
        assert t == t2

    def test_missing_required_field_raises(self):
        with pytest.raises(ValidationError):
            TargetModel(
                audit_unit="AU-001",
                severity="Low",
                title="t",
                description="d",
                endpoints=[],
                hypothesis_seeds=[],
                exploit_hints="",
                source_locations=[],
            )

    def test_empty_lists_allowed(self):
        t = TargetModel(
            finding_id="F-001",
            audit_unit="AU-001",
            severity="Low",
            title="t",
            description="d",
            endpoints=[],
            hypothesis_seeds=[],
            exploit_hints="",
            source_locations=[],
        )
        assert t.endpoints == []
        assert t.hypothesis_seeds == []
        assert t.source_locations == []


class TestHttpRequest:
    def test_create_with_defaults(self):
        r = HttpRequest(method="GET", url="/api", purpose="test")
        assert r.headers == {}
        assert r.body is None

    def test_with_body(self):
        r = HttpRequest(method="POST", url="/api", body='{"a":1}', purpose="post")
        assert r.body == '{"a":1}'


class TestHttpResponse:
    def test_create(self):
        r = HttpResponse(
            status_code=200,
            headers={"content-type": "text/html"},
            body="OK",
            elapsed_ms=42.0,
            indicators=[],
        )
        assert r.status_code == 200

    def test_indicators_list(self):
        r = HttpResponse(
            status_code=500,
            headers={},
            body="error",
            elapsed_ms=100.0,
            indicators=["sqli_error", "status_anomaly"],
        )
        assert "sqli_error" in r.indicators
        assert len(r.indicators) == 2


class TestStepModel:
    def test_create(self):
        req = HttpRequest(method="GET", url="/", purpose="baseline")
        resp = HttpResponse(
            status_code=200, headers={}, body="ok", elapsed_ms=10.0, indicators=[]
        )
        step = StepModel(
            step_number=1, phase="baseline", request=req, response=resp, analysis="ok"
        )
        assert step.step_number == 1
        assert step.phase == "baseline"


class TestEvidence:
    def test_create(self):
        req = HttpRequest(method="POST", url="/login", purpose="sqli")
        e = Evidence(
            request=req,
            response_summary="200 with admin data",
            indicator="sqli_error",
            significance="SQL error in response body",
        )
        assert e.indicator == "sqli_error"


class TestValidationResult:
    def test_create(self):
        vr = ValidationResult(
            finding_id="F-001",
            audit_unit="AU-001",
            verdict="confirmed",
            confidence=0.95,
            evidence=[],
            steps=[],
            requests_made=5,
            summary="Confirmed SQL injection",
        )
        assert vr.verdict == "confirmed"
        assert vr.confidence == 0.95

    def test_empty_evidence(self):
        vr = ValidationResult(
            finding_id="F-001",
            audit_unit="AU-001",
            verdict="refuted",
            confidence=0.8,
            evidence=[],
            steps=[],
            requests_made=3,
            summary="Not exploitable",
        )
        assert vr.evidence == []
        assert vr.steps == []


class TestDastReport:
    def test_create(self):
        vr = ValidationResult(
            finding_id="F-001",
            audit_unit="AU-001",
            verdict="confirmed",
            confidence=0.9,
            evidence=[],
            steps=[],
            requests_made=5,
            summary="s",
        )
        report = DastReport(
            target_url="https://app.example.com",
            neon_results_path="/tmp/neon",
            timestamp="2026-06-24T00:00:00Z",
            total_findings=1,
            confirmed=1,
            refuted=0,
            inconclusive=0,
            results=[vr],
        )
        assert report.total_findings == 1
        assert len(report.results) == 1

    def test_model_dump_json_serializable(self):
        vr = ValidationResult(
            finding_id="F-001",
            audit_unit="AU-001",
            verdict="confirmed",
            confidence=0.9,
            evidence=[],
            steps=[],
            requests_made=1,
            summary="s",
        )
        report = DastReport(
            target_url="https://app.example.com",
            neon_results_path="/tmp/neon",
            timestamp="2026-06-24T00:00:00Z",
            total_findings=1,
            confirmed=1,
            refuted=0,
            inconclusive=0,
            results=[vr],
        )
        serialized = json.dumps(report.model_dump())
        assert '"target_url"' in serialized

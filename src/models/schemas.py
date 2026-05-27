from __future__ import annotations

from pydantic import BaseModel


class TestTarget(BaseModel):
    finding_id: str
    audit_unit: str
    severity: str
    title: str
    description: str
    endpoints: list[str]
    hypothesis_seeds: list[str]
    exploit_hints: str
    source_locations: list[str]


class HttpRequest(BaseModel):
    method: str
    url: str
    headers: dict[str, str] = {}
    body: str | None = None
    purpose: str


class HttpResponse(BaseModel):
    status_code: int
    headers: dict[str, str]
    body: str
    elapsed_ms: float
    indicators: list[str]


class TestStep(BaseModel):
    step_number: int
    phase: str
    request: HttpRequest
    response: HttpResponse
    analysis: str


class Evidence(BaseModel):
    request: HttpRequest
    response_summary: str
    indicator: str
    significance: str


class ValidationResult(BaseModel):
    finding_id: str
    audit_unit: str
    verdict: str
    confidence: float
    evidence: list[Evidence]
    steps: list[TestStep]
    requests_made: int
    summary: str


class DastReport(BaseModel):
    target_url: str
    neon_results_path: str
    timestamp: str
    total_findings: int
    confirmed: int
    refuted: int
    inconclusive: int
    results: list[ValidationResult]

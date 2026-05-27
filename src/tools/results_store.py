from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

MAX_WRITE_SIZE = 1_000_000  # 1 MB per file
MAX_LOG_SIZE = 5_000_000    # 5 MB for append-only log

_AU_PATTERN = re.compile(r"^AU-\d{1,4}(-\d{1,4})?$")


def _output_dir() -> Path:
    p = Path(os.environ["OUTPUT_DIR"])
    p.mkdir(parents=True, exist_ok=True)
    return p


def _json_dir() -> Path:
    p = _output_dir() / "json"
    p.mkdir(exist_ok=True)
    return p


def _md_dir() -> Path:
    p = _output_dir() / "md"
    p.mkdir(exist_ok=True)
    return p


def _logs_dir() -> Path:
    p = _output_dir() / "logs"
    p.mkdir(exist_ok=True)
    return p


def _safe_audit_unit(audit_unit: str) -> str:
    """Validate audit_unit against strict allowlist."""
    if not _AU_PATTERN.match(audit_unit):
        raise ValueError(f"Invalid audit_unit: {audit_unit!r} — must match AU-NNN or AU-NNN-NNN")
    return audit_unit


def _check_size(content: str, label: str) -> str | None:
    """Return error JSON if content exceeds size limit, None otherwise."""
    if len(content) > MAX_WRITE_SIZE:
        return json.dumps({"error": f"{label} exceeds {MAX_WRITE_SIZE} byte limit ({len(content)} bytes)"})
    return None


def list_completed_validations() -> str:
    """Return audit units that already have validation results on disk."""
    d = _json_dir()
    completed = []
    for f in sorted(d.glob("validation-AU-*.json")):
        try:
            data = json.loads(f.read_text())
            completed.append({
                "audit_unit": data.get("audit_unit", ""),
                "verdict": data.get("verdict", ""),
                "finding_id": data.get("finding_id", ""),
            })
        except (json.JSONDecodeError, KeyError):
            continue
    return json.dumps({"completed": completed, "count": len(completed)}, indent=2)


def read_validation_result(audit_unit: str) -> str:
    """Read an existing validation result for a specific audit unit."""
    audit_unit = _safe_audit_unit(audit_unit)
    path = _json_dir() / f"validation-{audit_unit}.json"
    if not path.exists():
        return json.dumps({"error": f"No validation result found for {audit_unit}"})
    return path.read_text()


def write_validation_result(result_json: str) -> str:
    size_err = _check_size(result_json, "Validation result")
    if size_err:
        return size_err

    try:
        result = json.loads(result_json)
    except json.JSONDecodeError as e:
        return json.dumps({"error": f"Invalid JSON: {e}"})

    au = _safe_audit_unit(result.get("audit_unit", "unknown"))
    filename = f"validation-{au}.json"
    path = _json_dir() / filename
    path.write_text(json.dumps(result, indent=2))
    return json.dumps({"status": "ok", "path": str(path)})


def read_finding_report(audit_unit: str) -> str:
    """Read a finding's markdown report from md/validation-{audit_unit}.md."""
    audit_unit = _safe_audit_unit(audit_unit)
    path = _md_dir() / f"validation-{audit_unit}.md"
    if not path.exists():
        return json.dumps({"error": f"No finding report found for {audit_unit}"})
    return path.read_text()


def write_finding_report(audit_unit: str, finding_md: str) -> str:
    """Write a single finding's markdown report to md/validation-{audit_unit}.md."""
    size_err = _check_size(finding_md, "Finding report")
    if size_err:
        return size_err
    audit_unit = _safe_audit_unit(audit_unit)
    path = _md_dir() / f"validation-{audit_unit}.md"
    path.write_text(finding_md)
    return json.dumps({"status": "ok", "path": str(path)})


def write_dast_report(report_md: str) -> str:
    size_err = _check_size(report_md, "DAST report")
    if size_err:
        return size_err
    path = _output_dir() / "validation_summary.md"
    path.write_text(report_md)
    return json.dumps({"status": "ok", "path": str(path)})


def write_dast_sarif(results_json: str) -> str:
    size_err = _check_size(results_json, "SARIF input")
    if size_err:
        return size_err

    try:
        results = json.loads(results_json)
    except json.JSONDecodeError as e:
        return json.dumps({"error": f"Invalid JSON: {e}"})

    confirmed = [r for r in results if r.get("verdict") == "confirmed"]

    sarif = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "plum",
                    "version": "0.1.0",
                    "informationUri": "https://gitlab.cee.redhat.com/psse-research/plum",
                    "rules": [],
                }
            },
            "results": [],
        }],
    }

    rules_seen = set()
    run = sarif["runs"][0]

    for r in confirmed:
        fid = r.get("finding_id", "")
        if fid not in rules_seen:
            rules_seen.add(fid)
            run["tool"]["driver"]["rules"].append({
                "id": fid,
                "shortDescription": {"text": r.get("summary", fid)},
                "properties": {"precision": "high"},
            })

        severity_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note", "None": "note"}
        level = severity_map.get(r.get("dast_severity", r.get("severity", "")), "warning")

        run["results"].append({
            "ruleId": fid,
            "level": level,
            "message": {"text": r.get("summary", "")},
            "properties": {
                "audit-unit": r.get("audit_unit", ""),
                "confidence": r.get("confidence", 0),
                "validation-method": "dynamic-testing",
                "verdict": "confirmed",
            },
        })

    path = _output_dir() / "validation_summary.sarif"
    path.write_text(json.dumps(sarif, indent=2))
    return json.dumps({"status": "ok", "path": str(path), "confirmed_count": len(confirmed)})


def write_summary(report_json: str) -> str:
    size_err = _check_size(report_json, "Summary")
    if size_err:
        return size_err

    try:
        report = json.loads(report_json)
    except json.JSONDecodeError as e:
        return json.dumps({"error": f"Invalid JSON: {e}"})

    path = _output_dir() / "validation_summary.json"
    path.write_text(json.dumps(report, indent=2))
    return json.dumps({"status": "ok", "path": str(path)})


def append_log(entry: str) -> str:
    path = _output_dir() / "validation-log.txt"
    if path.exists() and path.stat().st_size > MAX_LOG_SIZE:
        return json.dumps({"error": f"Log file exceeds {MAX_LOG_SIZE} byte limit"})
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with open(path, "a") as f:
        f.write(f"[{timestamp}] {entry}\n")
    return json.dumps({"status": "ok"})


def write_finding_log(audit_unit: str, log_content: str) -> str:
    size_err = _check_size(log_content, "Finding log")
    if size_err:
        return size_err
    audit_unit = _safe_audit_unit(audit_unit)
    path = _logs_dir() / f"{audit_unit}.log"
    path.write_text(log_content)
    return json.dumps({"status": "ok", "path": str(path)})

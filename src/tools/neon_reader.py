from __future__ import annotations

import json
import re
from pathlib import Path

from src.models.schemas import TestTarget


def _results_path() -> Path:
    import os
    return Path(os.environ["NEON_RESULTS_PATH"])


def read_findings_sarif(results_path: Path | None = None) -> str:
    p = (results_path or _results_path()) / "findings.sarif"
    if not p.exists():
        return json.dumps({"error": f"findings.sarif not found at {p}"})
    data = json.loads(p.read_text())
    findings = []
    level_to_severity = {"error": "Critical", "warning": "Medium", "note": "Low"}
    for run in data.get("runs", []):
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "")
            rule = rules.get(rule_id, {})
            props = result.get("properties", {})
            locations = []
            for loc in result.get("locations", []):
                phys = loc.get("physicalLocation", {})
                art = phys.get("artifactLocation", {})
                region = phys.get("region", {})
                locations.append(f"{art.get('uri', '')}:{region.get('startLine', '')}")
            related = []
            for rl in result.get("relatedLocations", []):
                phys = rl.get("physicalLocation", {})
                art = phys.get("artifactLocation", {})
                region = phys.get("region", {})
                related.append({
                    "message": rl.get("message", {}).get("text", ""),
                    "location": f"{art.get('uri', '')}:{region.get('startLine', '')}",
                })
            audit_unit = props.get("audit-unit", "")
            if not audit_unit and re.match(r"^AU-\d+", rule_id):
                audit_unit = rule_id
            level = result.get("level", "")
            severity = props.get("severity", level_to_severity.get(level, level))
            findings.append({
                "finding_id": rule_id,
                "audit_unit": audit_unit,
                "severity": severity,
                "title": rule.get("name", rule_id),
                "description": result.get("message", {}).get("text", ""),
                "locations": locations,
                "related_locations": related,
            })
    return json.dumps(findings, indent=2)


def read_findings_report(results_path: Path | None = None) -> str:
    p = (results_path or _results_path()) / "findings-report.md"
    if not p.exists():
        return f"Error: findings-report.md not found at {p}"
    return p.read_text()


def read_api_spec(results_path: Path | None = None) -> str:
    p = (results_path or _results_path()) / "api-spec.md"
    if not p.exists():
        return f"Error: api-spec.md not found at {p}"
    return p.read_text()


def read_audit_plan(results_path: Path | None = None) -> str:
    p = (results_path or _results_path()) / "audit-plan.json"
    if not p.exists():
        return json.dumps({"error": f"audit-plan.json not found at {p}"})
    return p.read_text()



def _extract_exploit_hints(report_md: str, audit_unit: str) -> str:
    """Extract exploit-relevant sections from findings-report.md for a specific AU."""
    lines = report_md.split("\n")
    capturing = False
    captured: list[str] = []
    au_number = audit_unit.replace("AU-", "")

    for line in lines:
        if re.match(r"^###\s", line) and not capturing:
            sarif_findings = json.loads(read_findings_sarif())
            for f in sarif_findings:
                if f["audit_unit"] == audit_unit and (
                    f["title"].lower() in line.lower()
                    or f["finding_id"].split("/")[-1].replace("-", " ") in line.lower()
                ):
                    capturing = True
                    break
            continue
        if capturing:
            if re.match(r"^###\s", line) or line.strip() == "---":
                break
            if any(kw in line.lower() for kw in ["payload", "exploit", "inject", "attack", "curl", "get /", "post /", "put /", "delete /"]):
                captured.append(line)
            elif line.strip().startswith("```"):
                captured.append(line)
            elif captured and captured[-1].strip().startswith("```") and not line.strip().startswith("```"):
                captured.append(line)

    if not captured:
        sections = report_md.split("---")
        for section in sections:
            if audit_unit in section or f"AU-{au_number}" in section:
                for line in section.split("\n"):
                    if any(kw in line.lower() for kw in ["payload", "exploit", "inject", "attack"]):
                        captured.append(line)

    return "\n".join(captured) if captured else "No specific exploit hints extracted"


def _extract_endpoints_from_api_spec(api_spec_md: str) -> list[dict[str, str]]:
    """Extract endpoint method+path pairs from api-spec.md."""
    endpoints = []
    seen = set()

    heading_pattern = re.compile(r"####?\s+`(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^`]+)`")
    for match in heading_pattern.finditer(api_spec_md):
        key = (match.group(1), match.group(2))
        if key not in seen:
            seen.add(key)
            endpoints.append({"method": match.group(1), "path": match.group(2)})

    table_pattern_method_first = re.compile(r"\|\s*(GET|POST|PUT|DELETE|PATCH)\s*\|\s*`([^`]+)`")
    for match in table_pattern_method_first.finditer(api_spec_md):
        key = (match.group(1), match.group(2))
        if key not in seen:
            seen.add(key)
            endpoints.append({"method": match.group(1), "path": match.group(2)})

    table_pattern_path_first = re.compile(r"\|\s*`([^`]+)`\s*\|\s*(GET|POST|PUT|DELETE|PATCH|HEAD|\*)[^|]*\|")
    for match in table_pattern_path_first.finditer(api_spec_md):
        path = match.group(1)
        methods_str = match.group(2).strip()
        if methods_str == "*":
            methods = ["GET", "POST", "PUT", "DELETE"]
        elif "/" in methods_str:
            methods = [m.strip() for m in methods_str.split("/")]
        else:
            methods = [methods_str]
        for method in methods:
            key = (method, path)
            if key not in seen:
                seen.add(key)
                endpoints.append({"method": method, "path": path})

    return endpoints


def list_test_targets(results_path: Path | None = None) -> str:
    """Return a lightweight index of all findings: audit_unit, severity, title only."""
    rp = results_path or _results_path()
    sarif_raw = read_findings_sarif(rp)
    sarif_findings = json.loads(sarif_raw)
    if isinstance(sarif_findings, dict) and "error" in sarif_findings:
        return json.dumps(sarif_findings)

    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "error": 0, "warning": 2, "note": 3}
    index = []
    for f in sarif_findings:
        index.append({
            "audit_unit": f["audit_unit"],
            "finding_id": f["finding_id"],
            "severity": f["severity"],
            "title": f["title"],
        })
    index.sort(key=lambda x: severity_order.get(x["severity"], 99))
    return json.dumps({"total": len(index), "findings": index}, indent=2)


def get_test_target(audit_unit: str, results_path: Path | None = None) -> str:
    """Build and return a single TestTarget for the given audit_unit."""
    rp = results_path or _results_path()

    sarif_raw = read_findings_sarif(rp)
    sarif_findings = json.loads(sarif_raw)
    if isinstance(sarif_findings, dict) and "error" in sarif_findings:
        return json.dumps(sarif_findings)

    finding = None
    for f in sarif_findings:
        if f["audit_unit"] == audit_unit:
            finding = f
            break
    if finding is None:
        return json.dumps({"error": f"Audit unit {audit_unit} not found in findings.sarif"})

    audit_plan_raw = read_audit_plan(rp)
    try:
        audit_plan = json.loads(audit_plan_raw)
        au_map = {au["id"]: au for au in audit_plan.get("audit_units", [])}
    except (json.JSONDecodeError, KeyError):
        au_map = {}

    report_md = read_findings_report(rp)
    api_spec_md = read_api_spec(rp)
    all_endpoints = _extract_endpoints_from_api_spec(api_spec_md)

    au = au_map.get(audit_unit, {})
    if not au:
        base_au = re.sub(r"-\d+$", "", audit_unit)
        au = au_map.get(base_au, {})

    source_locations = finding.get("locations", [])
    for rl in finding.get("related_locations", []):
        loc = rl.get("location", "")
        if loc and loc not in source_locations:
            source_locations.append(loc)

    endpoint_strs = [f"{ep['method']} {ep['path']}" for ep in all_endpoints]
    exploit_hints = _extract_exploit_hints(report_md, audit_unit)

    target = TestTarget(
        finding_id=finding["finding_id"],
        audit_unit=audit_unit,
        severity=finding["severity"],
        title=finding["title"],
        description=finding["description"],
        endpoints=endpoint_strs,
        hypothesis_seeds=au.get("hypothesis_seeds", []),
        exploit_hints=exploit_hints,
        source_locations=source_locations,
    )
    return json.dumps(target.model_dump(), indent=2)

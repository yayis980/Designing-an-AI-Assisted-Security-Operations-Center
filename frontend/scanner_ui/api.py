"""The only file that talks to the backend.

It uses the backend's MCP scanner endpoints (all under /api/v1/scanner):

    GET  /scanner/findings                   -> every stored finding
    GET  /scanner/findings/{id}/analyses     -> saved Gemini analyses for one finding

The backend has no "servers" endpoint, so the servers shown in the UI are built
here: findings are grouped by their `target` field.

Every request needs the backend's API key in the X-API-Key header. Set it with
the SCANNER_API_KEY environment variable (the same value as SOC_API_KEY in the
backend's .env file).

The backend address defaults to http://localhost:8000/api/v1. To point at a
different machine, set the SCANNER_API_URL environment variable.
"""

import json
import os
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any

API_BASE = os.environ.get("SCANNER_API_URL", "http://localhost:8000/api/v1").rstrip("/")
SCANNER_BASE = f"{API_BASE}/scanner"

SEVERITIES = ["Critical", "High", "Medium", "Low"]

# How much each finding adds to a server's risk score (capped at 100).
SEVERITY_WEIGHT = {"Critical": 40, "High": 25, "Medium": 10, "Low": 3}


# ---------------------------------------------------------------- requests


def _api_key() -> str:
    key = os.environ.get("SCANNER_API_KEY") or os.environ.get("SOC_API_KEY")
    if not key:
        raise RuntimeError(
            "No API key set. Set the SCANNER_API_KEY environment variable to the "
            "backend's SOC_API_KEY value."
        )
    return key


def _backend_error(exc) -> RuntimeError:
    """Turn a network problem into a message the user can read."""
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 401:
            return RuntimeError("The backend rejected the API key (HTTP 401). Check SCANNER_API_KEY.")
        if exc.code == 503:
            return RuntimeError("The backend has no SOC_API_KEY configured (HTTP 503).")
        return RuntimeError(f"The backend returned an error (HTTP {exc.code}).")
    return RuntimeError(f"Could not reach the backend at {API_BASE} ({exc.reason})")


def _get(path: str) -> Any:
    request = urllib.request.Request(f"{SCANNER_BASE}{path}", headers={"X-API-Key": _api_key()})
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise _backend_error(exc)


def _latest_completed_analysis(finding_db_id: int) -> dict | None:
    """The newest analysis that finished, or None. A failure here is not fatal."""
    try:
        analyses = _get(f"/findings/{finding_db_id}/analyses")  # newest first
    except RuntimeError:
        return None
    return next((a for a in analyses if a.get("status") == "completed"), None)


# ----------------------------------------------------------- shaping data


def severity_label(scanner_severity: Any, ai_severity: str | None = None) -> str:
    """Map the scanner's severity (a word or a number) to Critical/High/Medium/Low.

    The backend does not normalize scanner_severity yet, so this accepts words
    ("high", "informational"...) and numbers (read as a 0-10 score). When the
    scanner gave nothing usable, the AI's severity is used, then "Low".
    """
    for value in (scanner_severity, ai_severity):
        if value is None:
            continue
        text = str(value).strip().lower()
        if text in ("critical", "high", "medium", "low"):
            return text.capitalize()
        if text == "informational":
            return "Low"
        try:
            score = float(text)
        except ValueError:
            continue
        if score >= 9:
            return "Critical"
        if score >= 7:
            return "High"
        if score >= 4:
            return "Medium"
        return "Low"
    return "Low"


def build_finding(raw: dict, analysis: dict | None) -> dict:
    """One stored finding (plus its newest analysis) -> one finding card."""
    evidence_lines = "\n".join(raw.get("evidence") or []) or "-"
    # The backend sends one evidence list; sandbox/runtime sources go under "Sandbox run".
    is_runtime = "runtime" in raw["source"].lower() or "sandbox" in raw["source"].lower()
    ai_text = "-"
    recommendation = "-"
    if analysis:
        ai_text = analysis.get("summary") or analysis.get("event_description") or "-"
        actions = analysis.get("recommended_actions") or []
        recommendation = "\n".join(f"- {a}" for a in actions) or "-"

    return {
        "id": raw["finding_id"],
        "db_id": raw["id"],
        "severity": severity_label(raw.get("scanner_severity"), (analysis or {}).get("ai_severity")),
        "title": raw["title"],
        "tool": raw.get("tool_name") or "-",
        "category": raw["category"],
        "source": raw["source"],
        "confidence": "-",
        "summary": (analysis or {}).get("summary") or raw["description"],
        "evidence": {
            "static": "-" if is_runtime else evidence_lines,
            "runtime": evidence_lines if is_runtime else "-",
            "ai": ai_text,
        },
        "recommendation": recommendation,
        "raw": raw,
    }


def _risk_score(findings: list) -> int:
    return min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in findings))


def _count_evidence(findings: list, kind: str) -> int:
    return sum(1 for f in findings if f["evidence"][kind] != "-")


def build_server(name: str, findings: list) -> dict:
    """All findings of one target -> one server card."""
    findings = sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))  # worst first
    tools = {f["tool"] for f in findings if f["tool"] != "-"}
    return {
        "id": name,
        "name": name,
        "description": "-",
        "risk_score": _risk_score(findings),
        "tools_count": len(tools),
        "permissions_count": 0,
        "static_hits": _count_evidence(findings, "static"),
        "sandbox_runs": _count_evidence(findings, "runtime"),
        "canary_hits": 0,
        "ai_notes": _count_evidence(findings, "ai"),
        "scan_time": "-",
        "findings": findings,
    }


def build_servers(raw_findings: list, analyses: dict) -> list:
    """Group findings by target, riskiest server first."""
    grouped: dict = {}
    for raw in raw_findings:
        grouped.setdefault(raw["target"], []).append(build_finding(raw, analyses.get(raw["id"])))
    servers = [build_server(name, group) for name, group in grouped.items()]
    servers.sort(key=lambda s: s["risk_score"], reverse=True)
    return servers


# ------------------------------------------------------------ public calls


def fetch_servers() -> list:
    """Return the scanned servers (one per finding target), each with its findings."""
    raw_findings = _get("/findings")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda f: _latest_completed_analysis(f["id"]), raw_findings))
    analyses = {f["id"]: a for f, a in zip(raw_findings, results) if a}
    return build_servers(raw_findings, analyses)


def start_scan(target: str) -> dict:
    """The backend has no endpoint for starting a scan, so this cannot do anything yet."""
    raise RuntimeError(
        "The backend has no scan endpoint yet. Scanner findings arrive through "
        "POST /api/v1/scanner/findings."
    )

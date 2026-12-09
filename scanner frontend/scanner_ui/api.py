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

import hashlib
import json
import os
import urllib.error
import urllib.request
import urllib.parse
import uuid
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


def normalize_severity(value: Any) -> str | None:
    """Map a severity (a word or a number) to Critical/High/Medium/Low, or None.

    The backend does not normalize scanner_severity yet, so this accepts words
    ("high", "informational"...) and numbers (read as a 0-10 score).
    """
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("critical", "high", "medium", "low"):
        return text.capitalize()
    if text == "informational":
        return "Low"
    try:
        score = float(text)
    except ValueError:
        return None
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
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

    scanner_label = normalize_severity(raw.get("scanner_severity"))
    ai_label = normalize_severity((analysis or {}).get("ai_severity"))

    return {
        "id": raw["finding_id"],
        "db_id": raw["id"],
        # Scanner and AI severities are kept apart: they need not agree.
        "scanner_severity_label": scanner_label or "-",
        "ai_severity_label": ai_label or "-",
        # Used for filters and counts: the scanner's view, else the AI's, else Low.
        "severity": scanner_label or ai_label or "Low",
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


def _risk_score(severities: list) -> int:
    """Sum of per-finding weights (Critical 40, High 25, Medium 10, Low 3), capped at 100."""
    return min(100, sum(SEVERITY_WEIGHT[sev] for sev in severities))


def _worst(severities: list) -> str | None:
    """The most serious severity in the list, or None when the list is empty."""
    return min(severities, key=SEVERITIES.index) if severities else None


def _count_evidence(findings: list, kind: str) -> int:
    return sum(1 for f in findings if f["evidence"][kind] != "-")


def build_server(name: str, findings: list) -> dict:
    """All findings of one target -> one server card."""
    findings = sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))  # worst first
    tools = {f["tool"] for f in findings if f["tool"] != "-"}
    ai_severities = [f["ai_severity_label"] for f in findings if f["ai_severity_label"] != "-"]
    return {
        "id": name,
        "name": name,
        "description": "-",
        "risk_score": _risk_score([f["severity"] for f in findings]),
        # Worst single finding: the server's headline level.
        "risk_level": _worst([f["severity"] for f in findings]) or "Low",
        # The same calculation using only the AI's severities (analyzed findings only).
        "ai_risk_score": _risk_score(ai_severities) if ai_severities else None,
        "ai_risk_level": _worst(ai_severities),
        "ai_analyzed": len(ai_severities),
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
    summaries = {}
    for raw in raw_findings:
        if raw["source"] == "http_check_summary":
            old = summaries.get(raw["target"])
            if old is None or raw["id"] > old["id"]:
                summaries[raw["target"]] = raw
    for raw in raw_findings:
        if raw["source"] == "http_check_summary":
            continue
        if raw["source"] == "http_header_check":
            summary = summaries.get(raw["target"])
            if not summary or not raw["finding_id"].startswith(summary["finding_id"].removesuffix("summary")):
                continue
        grouped.setdefault(raw["target"], []).append(build_finding(raw, analyses.get(raw["id"])))
    for target in summaries:
        grouped.setdefault(target, [])
    servers = [build_server(name, group) for name, group in grouped.items()]
    for server in servers:
        summary = summaries.get(server["id"])
        if summary:
            server["http_check"] = True
            server["description"] = summary["description"]
            server["http_evidence"] = "\n".join(summary.get("evidence") or [])
            if not server["findings"]:
                server["risk_level"] = None
    servers.sort(key=lambda s: s["risk_score"], reverse=True)
    return servers


# ------------------------------------------------------------ public calls


def fetch_servers() -> list:
    """Return the scanned servers (one per finding target), each with its findings."""
    raw_findings = _get("/findings")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda f: None if f["source"] == "http_check_summary" else _latest_completed_analysis(f["id"]), raw_findings))
    analyses = {f["id"]: a for f, a in zip(raw_findings, results) if a}
    return build_servers(raw_findings, analyses)


def _post_demo_finding(body: dict) -> dict:
    request = urllib.request.Request(
        f"{SCANNER_BASE}/findings",
        data=json.dumps(body).encode("utf-8"),
        headers={"X-API-Key": _api_key(), "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise _backend_error(exc)


def _start_demo(target: str) -> dict:
    """Submit explicitly simulated findings; no real server is contacted."""
    if not target.startswith("demo://") or not target[7:].strip():
        raise RuntimeError("Real scanning is not connected. Enter demo://test-server for a simulated demo.")
    if len(target) > 200:
        raise RuntimeError("Demo target must be 200 characters or fewer.")
    examples = [
        ("critical", "Excessive administrative permissions", "demo_admin", "Simulated static review: tool has unrestricted administrative permissions."),
        ("high", "Unauthorized file access", "demo_reader", "Simulated sandbox event: attempted access outside the permitted directory."),
        ("medium", "Insufficient input validation", "demo_input", "Simulated static review: input is not validated against the expected format."),
        ("low", "Verbose error messages", "demo_errors", "Simulated sandbox event: diagnostic details are exposed in an error message."),
    ]
    existing = {f["finding_id"] for f in _get("/findings")}
    fingerprint = hashlib.sha256(target.encode("utf-8")).hexdigest()[:24]
    for index, (severity, title, tool, evidence) in enumerate(examples):
        finding_id = f"demo-{fingerprint}-{index}"
        if finding_id in existing:
            continue
        _post_demo_finding({
            "finding_id": finding_id,
            "source": "demo_static" if index in (0, 2) else "demo_runtime",
            "target": target,
            "tool_name": tool,
            "category": "simulated_security_finding",
            "title": "[DEMO] " + title,
            "description": "Simulated demonstration only. " + title + ".",
            "scanner_severity": severity,
            "evidence": [evidence],
        })
    return {"target": target, "message": "Demo complete: 4 simulated findings. No real scan was performed."}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def inspect_http(target: str):
    """One ordinary HTTP GET, no redirects, no body, no credentials or backend key."""
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise RuntimeError("Enter a valid http:// or https:// URL without embedded credentials.")
    if parsed.query or parsed.fragment:
        raise RuntimeError("Use a URL without query parameters or fragments; these may contain private data.")
    if len(target) > 200 or any(c.isspace() for c in target):
        raise RuntimeError("Use a valid URL of at most 200 characters.")
    request = urllib.request.Request(target, headers={"User-Agent": "MCPScanner-HTTP-Check/1.0"}, method="GET")
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        response = opener.open(request, timeout=10)
    except urllib.error.HTTPError as exc:
        response = exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise RuntimeError(f"HTTP check could not complete: {exc}") from exc
    with response:
        status = response.code
        headers = response.headers
    if not 200 <= status < 300:
        raise RuntimeError(f"HTTP {status}: check the final URL directly. Redirects and error pages are not scored.")
    findings = []
    def add(code, title, severity, evidence):
        findings.append((code, title, severity, evidence))
    if parsed.scheme == "http":
        add("http", "Unencrypted HTTP connection", "medium", "The requested URL uses HTTP, not HTTPS.")
    if parsed.scheme == "https" and not headers.get("Strict-Transport-Security"):
        add("hsts", "HSTS header not present", "low", "Strict-Transport-Security was absent from the HTTPS response.")
    if not headers.get("Content-Security-Policy"):
        add("csp", "Content Security Policy header not present", "low", "Content-Security-Policy was absent from the response; relevance depends on content type.")
    if not headers.get("X-Content-Type-Options"):
        add("nosniff", "Content type protection header not present", "low", "X-Content-Type-Options was absent from the response.")
    if not headers.get("Referrer-Policy"):
        add("referrer", "Referrer Policy header not present", "low", "Referrer-Policy was absent; browsers may apply their own defaults.")
    if not headers.get("X-Frame-Options") and "frame-ancestors" not in (headers.get("Content-Security-Policy") or "").lower():
        add("frame", "No explicit anti-framing header observed", "low", "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed; relevance depends on content type.")
    evidence = [f"HTTP {status} response; redirects not followed; response body not read.", "HTTPS certificate and hostname validation passed." if parsed.scheme == "https" else "Plain HTTP was used."]
    for name in ("Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options"):
        evidence.append(f"{name}: {'present' if headers.get(name) else 'absent'}")
    return findings, evidence


def start_scan(target: str) -> dict:
    if target.startswith("demo://"):
        return _start_demo(target)
    if not target.startswith(("http://", "https://")):
        raise RuntimeError("Enter demo://test-server or an authorized http:// or https:// URL.")
    findings, evidence = inspect_http(target)
    run = "http-" + uuid.uuid4().hex + "-"
    for code, title, severity, observation in findings:
        _post_demo_finding({"finding_id": run+code, "source": "http_header_check", "target": target,
                            "tool_name": None, "category": "http_configuration_observation", "title": title,
                            "description": observation + " This is a configuration observation, not proof of exploitability.",
                            "scanner_severity": severity, "evidence": [observation, evidence[0]]})
    _post_demo_finding({"finding_id": run+"summary", "source": "http_check_summary", "target": target,
                        "tool_name": None, "category": "http_check_metadata", "title": "HTTP check summary (not a vulnerability)",
                        "description": f"Latest HTTP header check: {len(findings)} observations. Not an MCP scan or a complete security assessment.",
                        "scanner_severity": None, "evidence": evidence})
    return {"target": target, "message": f"HTTP check complete: {len(findings)} observations. No MCP tools or sandbox tests ran."}

#!/usr/bin/env python3
"""Convert Cisco MCP Scanner `--format raw` JSON to this capstone's SOC API schema.

Uses only the Python standard library. Dry-run by default. Does NOT perform a scan.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

SEVERITIES = {"HIGH", "MEDIUM", "LOW", "INFO"}


def truncate(value: object, limit: int) -> str:
    return str(value or "").strip()[:limit]


def convert_report(report: dict, target_override: str | None = None) -> list[dict]:
    """Map positive per-analyzer findings, not SAFE/UNKNOWN results, to SOC findings.

    Cisco `--format raw` uses {server_url, scan_results, requested_analyzers}.
    Scanner failures / incomplete scans are not interpreted as vulnerability findings.
    """
    if not isinstance(report, dict) or not isinstance(report.get("scan_results"), list):
        raise ValueError("Expected Cisco --format raw JSON with a scan_results array.")

    output = []
    for item in report["scan_results"]:
        if not isinstance(item, dict) or item.get("is_safe") is True:
            continue
        item_type = str(item.get("item_type") or "tool")
        item_name = (
            item.get("tool_name") or item.get("prompt_name")
            or item.get("resource_name") or item.get("resource_uri") or "unnamed-item"
        )
        target = truncate(
            target_override or item.get("server_name") or report.get("server_url") or "unknown-server",
            200,
        )
        analyzers = item.get("findings") or {}
        if not isinstance(analyzers, dict):
            continue
        for analyzer_name, detail in analyzers.items():
            if not isinstance(detail, dict):
                continue
            severity = str(detail.get("severity") or "UNKNOWN").upper()
            if severity not in SEVERITIES:
                continue
            threat_names = [str(t) for t in (detail.get("threat_names") or []) if isinstance(t, str)]
            count = detail.get("total_findings", 0)
            try:
                count = int(count)
            except (ValueError, TypeError):
                count = 0
            if count <= 0 and not threat_names:
                continue

            category = truncate(threat_names[0] if threat_names else analyzer_name, 100)
            summary = truncate(
                detail.get("threat_summary")
                or f"{analyzer_name} reported {count or len(threat_names)} potential issue(s) in {item_type} {item_name}.",
                4000,
            )
            title = truncate(f"{severity}: {category} — {item_name}", 200)
            stable_fields = [target, item_type, item_name, analyzer_name, severity, summary, *threat_names]
            stable_id = hashlib.sha256(
                json.dumps(stable_fields, ensure_ascii=False).encode("utf-8")
            ).hexdigest()[:24]
            evidence = [
                f"Scanner analyzer: {analyzer_name}",
                f"Scanned item: {item_type} / {item_name}",
                f"Reported findings: {count}",
            ]
            evidence.extend(f"Threat: {name}" for name in threat_names[:17])
            output.append({
                "finding_id": "CISCO-" + stable_id,
                "source": "cisco_mcp_scanner",
                "target": target,
                "tool_name": truncate(item_name, 200),
                "category": category,
                "title": title,
                "description": summary,
                "scanner_severity": severity.lower(),
                "evidence": [truncate(e, 1000) for e in evidence[:20]],
            })
    return output


def wazuh_event(finding: dict) -> dict:
    """Emit one JSON-line event for Wazuh logcollector + JSON decoder."""
    return {
        "integration": "cisco_mcp_scanner",
        "finding_id": finding["finding_id"],
        "target": finding["target"],
        "tool_name": finding["tool_name"],
        "severity": str(finding["scanner_severity"]).upper(),
        "category": finding["category"],
        "title": finding["title"],
        "description": finding["description"],
    }


def request_json(url: str, api_key: str, body: dict | None = None) -> object:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = Request(
        url, data=data,
        headers={"X-API-Key": api_key, "Content-Type": "application/json"},
        method="POST" if body is not None else "GET",
    )
    try:
        with urlopen(request, timeout=25) as response:
            return json.load(response)
    except HTTPError as exc:
        raise RuntimeError(f"SOC API returned HTTP {exc.code} at {url}") from exc
    except URLError as exc:
        raise RuntimeError(f"Could not connect to SOC API: {exc.reason}") from exc


def validate_api_base(api_base: str) -> str:
    api_base = api_base.rstrip("/")
    parts = urlsplit(api_base)
    if parts.scheme == "https" and parts.hostname:
        return api_base
    if parts.scheme == "http" and parts.hostname in {"127.0.0.1", "localhost", "::1"}:
        return api_base
    raise ValueError("Non-local SOC API addresses must use HTTPS; localhost may use HTTP.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="Cisco MCP Scanner --format raw JSON file")
    parser.add_argument("--target", help="Override the server label in findings")
    parser.add_argument("--wazuh-jsonl", type=Path, help="Append events to a JSONL file for Wazuh")
    parser.add_argument("--post", action="store_true", help="Submit findings to the SOC backend")
    parser.add_argument("--analyze", action="store_true", help="Also request Gemini analysis for newly posted findings")
    parser.add_argument("--api-base", default="http://127.0.0.1:8000/api/v1/scanner", help="SOC scanner API base URL")
    args = parser.parse_args()
    if args.analyze and not args.post:
        parser.error("--analyze requires --post")

    try:
        if args.report.stat().st_size > 20_000_000:
            raise ValueError("Report exceeds 20 MB; review and split it before posting.")
        report = json.loads(args.report.read_text(encoding="utf-8"))
        findings = convert_report(report, args.target)
        print(f"Converted {len(findings)} positive scanner finding(s).")
        if not findings:
            print("No positive findings mapped. Incomplete/UNKNOWN results are not treated as clean scans.")

        if args.wazuh_jsonl:
            args.wazuh_jsonl.parent.mkdir(parents=True, exist_ok=True)
            with args.wazuh_jsonl.open("a", encoding="utf-8") as out:
                for finding in findings:
                    out.write(json.dumps(wazuh_event(finding), ensure_ascii=False) + "\n")
            print(f"Appended {len(findings)} event(s) to {args.wazuh_jsonl}")

        if not args.post:
            print("Dry run: no SOC API requests sent. Use --post when ready.")
            return 0

        api_base = validate_api_base(args.api_base)
        api_key = os.environ.get("SOC_API_KEY")
        if not api_key:
            raise RuntimeError("Set the SOC_API_KEY environment variable before --post.")
        old = request_json(api_base + "/findings", api_key)
        if not isinstance(old, list):
            raise RuntimeError("SOC findings API did not return a list; aborting to avoid duplicate posts.")
        known_ids = {x.get("finding_id") for x in old if isinstance(x, dict)}
        new_count = 0
        for finding in findings:
            if finding["finding_id"] in known_ids:
                print(f"Skipping previously uploaded finding {finding['finding_id']}")
                continue
            created = request_json(api_base + "/findings", api_key, finding)
            if not isinstance(created, dict) or not isinstance(created.get("id"), int):
                raise RuntimeError("SOC did not return a numeric database ID.")
            new_count += 1
            if args.analyze:
                analysis = request_json(api_base + f"/findings/{created['id']}/analyze", api_key, {})
                status = analysis.get("status") if isinstance(analysis, dict) else "unknown"
                print(f"AI analysis for finding {created['id']}: {status}")
        print(f"Posted {new_count} new finding(s) to SOC backend.")
        return 0
    except (ValueError, OSError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

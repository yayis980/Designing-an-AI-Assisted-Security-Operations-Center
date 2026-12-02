#!/usr/bin/env python3
"""Safely forward Cisco MCP Scanner findings to the team's Wazuh JSONL collector over SSH.

Uses the conversion code already shipped in cisco_to_soc.py. Does not run a scan.
Sends only reported positive findings, and keeps local delivery IDs to avoid
resubmitting the same finding on each run. Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from cisco_to_soc import convert_report, wazuh_event

REMOTE_LOG = "/var/log/mcp-scanner/events.jsonl"
STATE_FILE = Path.home() / ".mcp_scanner_bridge" / "wazuh_sent.json"


def parse_report(path: Path, target: str | None = None) -> list[dict]:
    if path.stat().st_size > 20_000_000:
        raise ValueError("Report exceeds the 20 MB safety limit.")
    with path.open("r", encoding="utf-8") as f:
        report = json.load(f)
    return convert_report(report, target)


def destination_key(host: str, port: int, user: str) -> str:
    return f"{user}@{host}:{port}:{REMOTE_LOG}"


def event_hash(event: dict) -> str:
    payload = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def read_state(path: Path) -> dict[str, list[str]]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as f:
        state = json.load(f)
    if not isinstance(state, dict) or any(
        not isinstance(k, str) or not isinstance(v, list) or
        any(not isinstance(item, str) for item in v)
        for k, v in state.items()
    ):
        raise ValueError("Delivery state file has an invalid format; inspect it before proceeding.")
    return state


def write_state(path: Path, state: dict[str, list[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(temporary, path)


def forward(events: list[dict], *, host: str, port: int, user: str, key: Path) -> None:
    """Write UTF-8 JSON Lines to Wazuh using a non-interactive SSH command.

    The remote command is constant, not constructed from scan content.
    """
    payload = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events).encode("utf-8")
    cmd = [
        "ssh", "-T", "-i", str(key), "-p", str(port),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
        "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes",
        f"{user}@{host}", f"umask 027; cat >> {REMOTE_LOG}",
    ]
    result = subprocess.run(cmd, input=payload, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=45, check=False)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"SSH delivery failed (exit {result.returncode}): {detail}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", type=Path, help="Cisco MCP Scanner --format raw JSON report")
    p.add_argument("--send", action="store_true", help="Actually deliver findings (default: dry run)")
    p.add_argument("--force", action="store_true", help="Resend even if a finding was previously delivered")
    p.add_argument("--target", help="Optional server label override")
    p.add_argument("--host", default="127.0.0.1", help="SSH host (default: VirtualBox local port forward)")
    p.add_argument("--port", type=int, default=2222, help="SSH port (default 2222)")
    p.add_argument("--user", default="wazuhadmin", help="SSH user")
    p.add_argument("--key", type=Path, default=Path.home() / ".ssh" / "id_ed25519_wazuh",
                   help="Private SSH key file")
    p.add_argument("--state-file", type=Path, default=STATE_FILE,
                   help="Local deduplication state (outside Git repo by default)")
    args = p.parse_args(argv)
    if not 1 <= args.port <= 65535:
        p.error("SSH port must be between 1 and 65535")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*", args.user):
        p.error("Unexpected SSH username format")
    if not re.fullmatch(r"[A-Za-z0-9.:-]+", args.host):
        p.error("Unexpected SSH host format")
    if args.force and not args.send:
        p.error("--force requires --send")
    try:
        findings = parse_report(args.report, args.target)
        print(f"Converted {len(findings)} positive scanner finding(s).")
        if not findings:
            print("No positive findings to deliver; an UNKNOWN/incomplete scan is not a clean scan.")
            return 0
        state = read_state(args.state_file)
        dest = destination_key(args.host, args.port, args.user)
        sent = set(state.get(dest, []))
        pairs = [(wazuh_event(f), event_hash(wazuh_event(f))) for f in findings]
        unsent = [(event, digest) for event, digest in pairs if args.force or digest not in sent]
        print(f"Previously delivered: {len(pairs) - len(unsent)}; ready to send: {len(unsent)}")
        if not unsent:
            return 0
        if not args.send:
            print("Dry run: no SSH delivery. Add --send after setup is verified.")
            return 0
        if not args.key.is_file():
            raise RuntimeError(f"SSH private key not found: {args.key}")
        forward([event for event, _ in unsent], host=args.host, port=args.port,
                user=args.user, key=args.key)
        state[dest] = sorted(sent.union(digest for _, digest in unsent))
        write_state(args.state_file, state)
        print(f"Delivered {len(unsent)} Wazuh event(s) to {args.user}@{args.host}:{REMOTE_LOG}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

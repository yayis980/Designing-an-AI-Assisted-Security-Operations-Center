# Cisco MCP Scanner bridge for the team's SOC project

This add-on is for the existing FastAPI backend in `backend/app/main.py`. It converts Cisco MCP Scanner JSON reports into the `POST /api/v1/scanner/findings` schema already implemented by your teammates. It can also produce JSON lines for Wazuh. **It does not change your backend, install Wazuh, or execute scans automatically.**

Keep this folder under `integrations/mcp_scanner_bridge/` on your own Git branch. Do not commit secrets or the 10.6 GB OVA.

## 1. Verify the bridge (no scanner needed)

From this folder:

```powershell
python -m unittest discover -s tests -v
python cisco_to_soc.py sample_cisco_report.json
```

You should see `Converted 1 positive scanner finding(s)` and `Dry run`.

## 2. Start the team's backend (separate terminal)

From the team's project root, first install its dependencies if needed and configure your project-root `.env` with **SOC_API_KEY**; do not commit that file.

```powershell
python -m pip install -r backend/requirements.txt
python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

For PowerShell, set `$env:SOC_API_KEY` to the same value used by the backend, without placing the key in a committed script.

## 3. Produce a real Cisco report

Install the scanner separately following Cisco's instructions at https://github.com/cisco-ai-defense/mcp-scanner. For an **MCP server you control**, use its actual endpoint:

```powershell
mcp-scanner --log-level error --analyzers yara --format raw --server-url https://YOUR-AUTHORIZED-MCP-SERVER/mcp --output cisco-results.json
```

If the installed scanner's CLI differs, run `mcp-scanner --help` and use the `--format raw` output mode. This bridge requires the wrapped JSON schema with `scan_results`, not `--raw` bare-array mode.

> Only scan systems you own or are authorized to assess. Prefer YARA-only static/read-only checks to begin. Inspect the report for sensitive data before sharing.

## 4. Convert and submit findings to the team's backend

Dry run first (does not send anything):

```powershell
python cisco_to_soc.py cisco-results.json
```

Then, with the backend running locally and `SOC_API_KEY` set:

```powershell
python cisco_to_soc.py cisco-results.json --post
```

Use `--post --analyze` to additionally request Gemini analysis for **new** findings. This calls a separate endpoint and may incur API usage. The bridge first fetches existing findings and skips matching stable IDs on subsequent runs. It does not mark incomplete/UNKNOWN scans as safe.

Open `http://127.0.0.1:8000/docs` or run the existing PySide6 frontend to view stored results. **New Scan in the frontend is not wired to scanner execution yet.**

## 5. Optional: make Wazuh generate scanner alerts

Generate JSONL events from the report:

```powershell
python cisco_to_soc.py cisco-results.json --wazuh-jsonl scan-events.jsonl
```

Transfer this file securely to the Ubuntu VM (e.g., using SCP through an authorized private connection). On the Wazuh VM, create the log file and append the events:

```bash
sudo mkdir -p /var/log/mcp-scanner
sudo touch /var/log/mcp-scanner/events.jsonl
sudo chmod 644 /var/log/mcp-scanner/events.jsonl
# After uploading scan-events.jsonl into your home directory:
sudo tee -a /var/log/mcp-scanner/events.jsonl < scan-events.jsonl >/dev/null
```

Add `wazuh/localfile-snippet.xml` **inside the existing `<ossec_config>`** in `/var/ossec/etc/ossec.conf` (do not replace that file). Merge `wazuh/mcp_scanner_rules.xml` into `/var/ossec/etc/rules/local_rules.xml` (do not replace existing rules). Verify the config and rules using Wazuh's test tools, and then restart the manager to apply the change:

```bash
sudo /var/ossec/bin/wazuh-logcollector -t
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

Use `/var/ossec/bin/wazuh-logtest` to test a single JSON line before relying on dashboard alerts. If you test the event **before** configuring collection, append it again **after** restarting Wazuh so the tailer can pick up the new line.

Important: Wazuh does not automatically receive the events just because the bridge generated a local Windows file. You must deliver the JSONL to a monitored path on Ubuntu or use a Wazuh agent on the scanner host. For regular scanning, automate the transfer securely rather than copying manually. Review permissions and lock down the VM/network before integrating across teammates' machines.

## Current boundaries

- This adapter handles Cisco MCP Scanner's documented `--format raw` per-analyzer results. Other scanner versions/engines may require mapping updates.
- This bridge sends **reported positive findings** only; it does not store scan-completed or scan-error statuses in the team's SOC API, and no scan service is launched from the UI.
- In a live scan, confirm the output shape with a sample before trusting the mapping.
- The provided sample report is synthetic; it proves data formatting only, not real vulnerability detection.
- Never commit `.env`, API keys, credentials, Wazuh certificates, private logs, or VM image files.

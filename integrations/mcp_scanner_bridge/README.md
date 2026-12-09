# Cisco MCP Scanner Integration

This bridge connects **Cisco MCP Scanner** to our AI-Assisted Security Operations Center. It converts scanner results into findings for our **FastAPI backend** and security events for **Wazuh**.

## What it does

- Reads a Cisco MCP Scanner JSON report.
- Sends positive findings to the SOC backend through its API.
- Forwards findings to Wazuh over SSH, where custom rules generate alerts.
- Avoids resending the same Wazuh finding on normal repeat runs.

## Requirements

- Python 3.10+ and Cisco MCP Scanner installed.
- SOC backend running with `SOC_API_KEY` configured (for API uploads).
- Wazuh Manager running with our custom scanner rules and JSON log collector.
- SSH key access to the Wazuh VM (for automatic forwarding).

## How to run

Open PowerShell in `integrations/mcp_scanner_bridge`.

**Test the bridge:**

```powershell
python -m unittest discover -s tests -v
python cisco_to_soc.py sample_cisco_report.json
```

**Send findings to the SOC backend:**

```powershell
# Set SOC_API_KEY in this terminal first
python cisco_to_soc.py sample_cisco_report.json --post
```

**Forward findings to Wazuh:**

```powershell
python forward_to_wazuh.py sample_cisco_report.json --send
```

Replace `sample_cisco_report.json` with a JSON report from an authorized Cisco MCP scan when ready to use real results. Each delivery command is separate; the bridge does not schedule scans automatically.

## Verify in Wazuh

Open **Wazuh Dashboard → Threat Hunting → Events** and search:

```text
rule.id:100151
```

Rule `100151` identifies high-severity scanner findings (level 12). If alerts stop appearing, check whether `wazuh-logcollector` is running:

```bash
sudo /var/ossec/bin/wazuh-control status | grep logcollector
```

For initial SSH and Wazuh setup, see `AUTO_FORWARD_SETUP.md` and `wazuh/`.

**Note:** Our end-to-end tests used **synthetic findings**, not real detected vulnerabilities. 

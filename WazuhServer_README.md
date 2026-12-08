# Wazuh Security Monitoring — Infrastructure

Part of the **Designing an AI-Assisted Security Operations Center** CPSC 491 capstone.

## Overview

This branch documents the Wazuh monitoring environment built for the project. Wazuh receives Windows endpoint events and can ingest JSON-formatted Cisco MCP Scanner findings to create security alerts.

**Verified in the team lab:**

- Ubuntu Server **24.04.3 LTS** in Oracle VirtualBox, with **Wazuh 4.14.10** Manager, Indexer, and Dashboard.
- Virtual machine configuration: **8 GB RAM, 4 vCPUs, and 60 GB virtual disk**.
- Windows 11 Wazuh agent named **`win11-lab`**, enrolled and shown as **Active**.
- A synthetic Windows Application error recorded by Wazuh as rule **`60602` (level 9)**.
- A simulated MCP scanner finding ingested through a JSONL log and detected by custom rule **`100151` (level 12)**.

These are **local, authorized demonstrations**, not evidence of attacks against live systems. Wazuh is distinct from the project's PySide6 desktop dashboard and Gemini analysis API.

## Architecture

```text
Windows 11 computer                  Cisco MCP Scanner JSON report
  Wazuh agent                             |
      |                        JSONL export / optional SSH forwarding
      |                                     |
      +------------------+------------------+
                         |
              Ubuntu / Wazuh Manager
              (rules + log collection)
                         |
                   Wazuh Indexer
                         |
                  Wazuh Dashboard
```

**Integration boundary:** We demonstrated both Windows event collection and MCP scanner event ingestion. Uploading a scanner finding to FastAPI does **not**, by itself, forward it to Wazuh. The Cisco-to-SOC bridge, Wazuh forwarding helper, and Gemini endpoint are separate operations unless deliberately orchestrated.

## Start the Wazuh VM

Google Drive: [https://drive.google.com/file/d/1iyWqKXxMk0kWYdeWQ3Fge9L0zx2HvkBv/view?usp=sharing]
1. Install Oracle VirtualBox on the host.
2. Import the OVA distributed to the team: **File → Import Appliance**, select the OVA, and complete the import. The original `README.txt` on this branch contains the shared OVA location. Get login credentials privately; never publish them.
3. Start the VM (named `WazuhTest` in our lab) and let Ubuntu boot.
4. Confirm the three services from an Ubuntu terminal:

```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard
```

Each should report `active`. If a service is stopped, investigate its logs rather than repeatedly reinstalling it.

### Open the dashboard from Windows

For **our tested VirtualBox NAT configuration**, the Windows host forwards **TCP 2222 → guest TCP 22** (SSH). Run the following in Windows PowerShell:

```powershell
ssh -N -p 2222 -L 127.0.0.1:18443:127.0.0.1:443 wazuhadmin@127.0.0.1
```

Leave that PowerShell window open. Browse to **https://127.0.0.1:18443** and sign in with Wazuh Dashboard credentials provided privately. Your browser may warn about the local, self-signed TLS certificate; verify that you are connecting to your own lab before continuing.

This SSH tunnel is for dashboard access. It is not a public dashboard deployment.

## Windows 11 agent

With VirtualBox NAT, our agent setup used local **TCP 1514** for agent traffic and **TCP 1515** for enrollment, forwarded to the Ubuntu guest. Check reachability in **Administrator PowerShell**:

```powershell
Test-NetConnection 127.0.0.1 -Port 1514
Test-NetConnection 127.0.0.1 -Port 1515
```

Install the matching Wazuh **4.14.10** Windows agent if it is not already installed. The original tested installation command was:

```powershell
Start-Process msiexec.exe -Wait -ArgumentList '/i "C:\PATH\TO\wazuh-agent-4.14.10-1.msi" /qn WAZUH_MANAGER=127.0.0.1 WAZUH_REGISTRATION_SERVER=127.0.0.1 WAZUH_AGENT_NAME=win11-lab'
Start-Service wazuhsvc
Get-Service wazuhsvc
```

Replace the MSI path with the actual downloaded installer. Do not reinstall or re-enroll an existing working agent. In Wazuh Dashboard → **Agents management / Endpoints**, verify `win11-lab` is **Active**.

### Demonstrate event collection

On Windows, run as Administrator:

```powershell
eventcreate /T ERROR /ID 100 /L APPLICATION /SO WazuhAgentTest /D "TEST ONLY - Wazuh Windows agent verification"
```

In Wazuh Dashboard, open **Threat Hunting → Events**, set a time range covering the new event, refresh, and filter:

```text
agent.name:win11-lab AND rule.id:60602
```

This rule matched the team's earlier test. If the exact rule is not returned, first filter by `agent.name:win11-lab` and inspect the event and current rules; a Windows event is not guaranteed to become an alert in every installation.

## MCP Scanner → Wazuh alerts

Our lab used the following integration:

```text
Cisco report → JSONL scanner events → /var/log/mcp-scanner/events.jsonl
             → Wazuh Logcollector → local detection rule 100151
```

The bridge resources, when included in the repository, are in:

- `integrations/mcp_scanner_bridge/cisco_to_soc.py`
- `integrations/mcp_scanner_bridge/forward_to_wazuh.py` (optional SSH forwarding add-on)
- `integrations/mcp_scanner_bridge/wazuh/localfile-snippet.xml`
- `integrations/mcp_scanner_bridge/wazuh/mcp_scanner_rules.xml`

To inspect the configured collection file on Ubuntu:

```bash
sudo ls -l /var/log/mcp-scanner/events.jsonl
sudo /var/ossec/bin/wazuh-logcollector -t
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-control status
```

The `<localfile>` configuration belongs **inside the existing** `/var/ossec/etc/ossec.conf`. The custom scanner rules belong in the Wazuh local rules configuration (merge them; do **not** replace other rules). After changes, validate the configuration and restart the manager:

```bash
sudo systemctl restart wazuh-manager
```

When a JSONL event is appended to the monitored file, look in **Threat Hunting → Events** for:

```text
rule.id:100151
```

Rule `100151` is our high-severity scanner alert (level 12). The earlier integration was validated with **simulated** scanner findings; it does not imply a fully automatic continuous scan-to-Wazuh-to-Gemini workflow.

For scanner-side conversion and optional delivery, refer to the MCP Scanner branch documentation and `integrations/mcp_scanner_bridge/` if installed.

## Troubleshooting

| Symptom | Check |
|---|---|
| Dashboard does not open | VM booted; dashboard service active; SSH port 2222 forwarded; tunnel terminal still running |
| Agent shows Disconnected | Agent service on Windows; TCP 1514/1515 forwarding; VM Manager running |
| Test alert is missing | Time filter, correct agent, Wazuh logcollector, matching detection rule |
| Scanner alert is missing | JSONL appended on **Ubuntu**, correct `<localfile>` configuration, local rule `100151`, collector active |
| Permission denied over SSH | Correct account, SSH key/enrollment, ownership of monitored JSONL file |

## Security and project scope

The **working Wazuh alerting integration** is a verified project milestone.

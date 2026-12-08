# Designing an AI-Assisted Security Operations Center

**CPSC 491 Senior Capstone | California State University, Fullerton**

## Project Overview

This project implements a prototype AI-assisted Security Operations Center (SOC) for collecting security events, reviewing Model Context Protocol (MCP) scanner findings, and generating AI-assisted threat assessments.

The system brings together **Wazuh** for security monitoring, **Cisco MCP Scanner** for checking MCP tools and server configurations, a **FastAPI** backend with **SQLite** storage, **Google Gemini** for structured security analysis, and a **PySide6** desktop dashboard for reviewing findings.

The core components have been implemented and demonstrated. Real Cisco Scanner findings have been imported into the backend and displayed in the desktop dashboard; Gemini analyses have been generated and retrieved from the database; and Wazuh has received both Windows test events and simulated scanner alerts. These workflows have been verified individually. A single, fully automated scan-to-Wazuh-to-Gemini pipeline has **not** been established.

## System Architecture

```text
Cisco MCP Scanner (CLI)         Windows 11 Wazuh Agent
          |                              |
          v                              v
   JSON scan report               Wazuh Manager
          |                              |
          v                              v
 Cisco-to-SOC bridge             Wazuh Indexer
          |                              |
          v                              v
     FastAPI backend              Wazuh Dashboard
          |
          v
      SQLite database
          |                
          +----> Gemini AI analysis (on request)
          |
          v
   PySide6 SOC dashboard
```

The Cisco-to-SOC bridge can also **export scanner events as JSONL** for separate ingestion by Wazuh using custom log collection and detection rules. This is a configured/tested integration path, not an automatic consequence of posting findings to FastAPI.

## Main Components

### Wazuh Monitoring

Wazuh runs on an Ubuntu Server virtual machine in VirtualBox and includes the **Manager, Indexer, and Dashboard**. A Windows 11 agent named `win11-lab` was enrolled and verified as **Active**. A Windows test application event produced a Wazuh alert (rule `60602`, level 9). Simulated Cisco MCP Scanner events were also ingested using a monitored JSONL file and custom detection rule `100151` (level 12).

The Wazuh Dashboard is for monitoring endpoint events and security alerts. It is separate from the project's custom PySide6 dashboard. The Ubuntu VM and its credentials are **not** distributed in this repository.

### Cisco MCP Scanner and Bridge

The external [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) CLI performs security checks against MCP-related inputs. In our verified test, the **YARA static analyzer** inspected a local, deliberately suspicious MCP tool-definition JSON file and reported **HIGH: PROMPT INJECTION** for the `read_config` tool.

The project integration at `integrations/mcp_scanner_bridge/` converts the scanner's `--format raw` JSON output into the backend's finding schema. It supports dry-run conversion, authenticated submission to FastAPI, optional Gemini analysis of newly submitted findings, duplicate avoidance, and optional Wazuh JSONL export. The scanner is a separate dependency; it is not installed by the backend requirements file.

### FastAPI Backend and Database

The Python/FastAPI backend:

- Validates and persists scanner findings in SQLite.
- Protects scanner routes using `X-API-Key` authentication.
- Sanitizes scanner data before sending it to Gemini.
- Stores structured AI analyses with threat type, severity, summary, and recommended actions.
- Retains original findings and records a failed analysis status if an AI request fails.
- Exposes Swagger documentation for testing and demonstrations.

### Gemini AI Analysis

Gemini analyzes a **stored** scanner finding when the analysis endpoint is called. It returns an event description, threat classification, AI severity, summary, and recommended actions. The AI severity is kept distinct from the scanner's own severity assessment. Previous analyses can be retrieved without making another Gemini request.

### PySide6 Desktop Dashboard

The `frontend/` application connects to the live FastAPI API and displays saved findings grouped by target, severity breakdowns, evidence, risk scoring, and available Gemini analyses. A real Cisco-reported prompt-injection finding was displayed successfully in this interface.

**Important:** Dashboard pipeline labels and computed risk scores summarize available stored data. They are **not independent proof** that enumeration, sandbox execution, or every scan stage ran for a particular finding. The current `frontend/` **New Scan** button's execution of the real Cisco CLI remains pending verification; the confirmed workflow uses the scanner CLI and bridge described below.

Some project distributions also contain a separate `scanner frontend/` application with demo-mode findings and basic HTTP-header checks. Those modes do **not** by themselves run the Cisco MCP Scanner and should be described as demonstrations or HTTP checks, respectively.

## Project Structure

```text
Designing-an-AI-Assisted-Security-Operations-Center/
├── backend/
│   ├── app/
│   │   ├── ai/                  # Gemini adapters, prompts, sanitization
│   │   ├── api/                 # FastAPI routes and authentication
│   │   ├── database/            # SQLAlchemy models and persistence
│   │   ├── services/            # Event parsing and support services
│   │   └── main.py
│   ├── docs/
│   ├── tests/
│   └── requirements.txt
├── frontend/                    # Backend-connected PySide6 app
│   ├── scanner_ui/
│   ├── main.py
│   └── requirements.txt
├── scanner frontend/            # Optional alternate/demo UI, if present
├── integrations/
│   └── mcp_scanner_bridge/      # Cisco converter and Wazuh rules (add-on)
├── .env                         # Local secrets; do not commit
└── README.md
```

The `integrations/` directory comes from the separately supplied Cisco bridge add-on and may not exist in an unmodified clone until it is installed.

## Quick Start (Windows PowerShell)

### 1. Install Backend Dependencies

Run from the project root:

```powershell
python -m pip install -r backend/requirements.txt
```

### 2. Configure API Keys

Create a project-root `.env` file:

```env
SOC_API_KEY=replace_with_your_backend_api_key
GEMINI_API_KEY=replace_with_your_google_gemini_api_key
```

`SOC_API_KEY` authorizes requests **to FastAPI**; `GEMINI_API_KEY` allows the backend to call **Gemini**. They are separate keys. Never commit `.env` or display API keys during a demo.

### 3. Start FastAPI

```powershell
python -m uvicorn app.main:app --reload --app-dir backend --host 127.0.0.1 --port 8000
```

Swagger documentation: **http://127.0.0.1:8000/docs**

### 4. Start the Desktop Dashboard

Open a second PowerShell window in the project root:

```powershell
python -m pip install -r frontend/requirements.txt
$env:SCANNER_API_URL = "http://127.0.0.1:8000/api/v1"
$env:SCANNER_API_KEY = (python -c "from dotenv import dotenv_values; print(dotenv_values('.env').get('SOC_API_KEY', ''))").Trim()
cd frontend
python main.py
```

Keep the backend running in its terminal. The desktop app reads stored findings when it loads; **restart the app** to see findings imported after it was opened if the current build does not refresh them automatically.

## Import a Real Cisco MCP Scanner Finding

These steps demonstrate the validated **CLI → bridge → API → dashboard** workflow. Only scan systems or local files that you own or are authorized to assess.

1. Install Cisco MCP Scanner separately and verify it is available:

   ```powershell
   mcp-scanner --help
   ```

2. Run its YARA static analyzer against a local MCP tools JSON file. The following captures the JSON output as UTF-8 **without a BOM**, which works reliably with the bridge on Windows PowerShell:

   ```powershell
   $tools = "C:\path\to\your-test-tools.json"
   $report = Join-Path $env:TEMP "soc_scan_results.json"
   $json = mcp-scanner --analyzers yara --format raw static --tools $tools | Out-String
   [System.IO.File]::WriteAllText($report, $json, (New-Object System.Text.UTF8Encoding($false)))
   Get-Content $report -Raw | ConvertFrom-Json | Select-Object server_url, scan_results
   ```

3. With `integrations/mcp_scanner_bridge/` installed, preview the conversion:

   ```powershell
   python .\integrations\mcp_scanner_bridge\cisco_to_soc.py "$report"
   ```

4. Load the backend API key and submit positive findings:

   ```powershell
   $env:SOC_API_KEY = (python -c "from dotenv import dotenv_values; print(dotenv_values('.env').get('SOC_API_KEY', ''))").Trim()
   python .\integrations\mcp_scanner_bridge\cisco_to_soc.py "$report" --post
   ```

   Add `--analyze` to the submission command **only when you want Gemini to analyze newly posted findings**. This may incur API usage. The bridge skips duplicates with matching stable finding IDs.

5. Reopen the PySide6 dashboard, select the new scan target, and inspect the imported finding. The verified demonstration showed **HIGH: PROMPT INJECTION — read_config**, reported by `cisco_mcp_scanner` from a **synthetic local test input**.

## Wazuh Demo and Scanner Event Ingestion

Start the Ubuntu Wazuh VM in VirtualBox. For the local VM's tested SSH-port-forward configuration, open a PowerShell tunnel (replace the Ubuntu account name as needed):

```powershell
ssh -N -p 2222 -L 127.0.0.1:18443:127.0.0.1:443 <ubuntu-user>@127.0.0.1
```

Then visit **https://127.0.0.1:18443**, sign in to the Wazuh Dashboard, and verify the Windows agent is Active. Under **Threat Hunting → Events**, filter for `agent.name:win11-lab` and inspect Windows test rule `60602`. The previously configured custom scanner rule is `100151`. Adjust the time range to include the test event timestamps.

To prepare a scanner report for Wazuh ingestion:

```powershell
python .\integrations\mcp_scanner_bridge\cisco_to_soc.py "$report" --wazuh-jsonl scan-events.jsonl
```

**JSONL export alone does not deliver an event to Wazuh.** The file must be transferred or forwarded to the monitored log path, and the Wazuh log-collection configuration and custom rules must be installed. See `integrations/mcp_scanner_bridge/README.md` for configuration, rule validation, and log ingestion instructions. This process was tested with simulated alerts but is not a continuously automated cross-system feed.

## Scanner API Reference

All of these endpoints use the `X-API-Key` header with the backend `SOC_API_KEY` value.

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/scanner/findings` | Validate and save one scanner finding |
| `GET` | `/api/v1/scanner/findings` | List saved findings |
| `GET` | `/api/v1/scanner/findings/{finding_db_id}` | Retrieve one saved finding |
| `POST` | `/api/v1/scanner/findings/{finding_db_id}/analyze` | Generate and store a new Gemini assessment |
| `GET` | `/api/v1/scanner/findings/{finding_db_id}/analyses` | Retrieve previous assessments without calling Gemini |

The path ID is the **numeric database ID**, not the scanner's string `finding_id`. API details are in `backend/docs/MCP_SCANNER_API.md`.

## Testing and Verified Demonstrations

Run backend tests from the project root:

```powershell
python -m pytest backend/tests -v
```

When the bridge add-on is installed, run its tests from its own directory:

```powershell
Push-Location integrations\mcp_scanner_bridge
python -m unittest discover -s tests -v
Pop-Location
```

The following have been demonstrated in the local project setup:

- **Wazuh:** Active Windows agent, Windows test alert (rule `60602`), and simulated scanner alert (rule `100151`).
- **Cisco:** Local static YARA scan of a synthetic MCP tool definition; one HIGH prompt-injection finding reported.
- **Bridge/API:** Cisco result converted and successfully posted as a stored finding.
- **Dashboard:** The newly posted Cisco finding appeared with its source, severity, category, and evidence.
- **Gemini:** Stored finding analysis returned `completed`; its assessment and recommended actions were saved and retrieved through the API.

These are **demonstrated component integrations**, not a claim that all activities run automatically from one click or that a simulated finding is a real exploited vulnerability.

## Current Status and Scope

The project successfully integrates Cisco MCP Scanner, FastAPI, SQLite, Google Gemini, Wazuh, and a PySide6 dashboard.

Real Cisco scanner results have been successfully submitted to the backend and displayed in the dashboard. Gemini has successfully generated and stored AI security assessments, while Wazuh has demonstrated Windows event monitoring and MCP scanner alert detection.

All major components have been implemented and individually validated. Automatic orchestration of scanning, Wazuh forwarding, and Gemini analysis remains a separate integration verification step.

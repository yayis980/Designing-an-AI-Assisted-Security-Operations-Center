# Designing an AI-Assisted Security Operations Center

The intended approach to this project is an MCP server scanner that examines MCP server code, permissions, and runtime behavior. The scanner is intended to identify vulnerabilities, patterns in behavior, and changes in expected behavior, and report them by threat level. The AI-assisted SOC backend stores findings and supports additional analysis using Google Gemini. A Python/PySide6 desktop dashboard displays the findings, risk scores, evidence, and AI recommendations.

## Current implementation

The updated frontend supports two ways to generate findings from the **New scan** button:

- **Simulated MCP scan:** generates four labeled demo findings to demonstrate the frontend, backend, database, and risk scoring integration. No real MCP scan is performed.
- **HTTP URL check:** performs basic HTTP security configuration checks against an authorized website or local HTTP server and stores the resulting observations in the existing backend. This does not enumerate MCP tools, run sandbox tests, or perform a complete vulnerability assessment.

The backend can also receive findings from an external MCP scanner through its existing API. Integration with the team's actual MCP scanner is not included in this distribution. Gemini analysis is requested separately and is not automatically triggered by the New scan button.

## 1. Prerequisites

- Windows 10 or 11 (the included batch files and executable build instructions are for Windows).
- Python 3.10 or later; Python 3.12 is recommended for a compatible development environment. Install from [python.org](https://www.python.org/downloads/) if necessary and ensure Python is available from PowerShell.
- Internet access to install dependencies and, optionally, call Gemini or check authorized external URLs.
- A Gemini API key is optional for the dashboard and required only for AI analysis.

Extract the project ZIP before running any commands. These instructions assume the latest HTTP-enabled `scanner frontend` folder is installed alongside the original `backend` folder.

```text
project folder/
├── backend/
│   ├── .env
│   ├── app/
│   ├── tests/
│   └── requirements.txt
├── docs/
│   └── backend/
├── scanner frontend/
│   ├── scanner_ui/
│   ├── main.py
│   ├── requirements.txt
│   ├── run.bat
│   └── build_exe.bat
└── README.md
```

If updating an older copy of the project, back up the original frontend and replace it with the HTTP-enabled version before proceeding. The backend does not require code or database schema changes for this frontend update.

## 2. Configure the backend API keys

Open `backend/.env` in VS Code or another text editor. If the file does not exist, create it with the exact name `.env` (not `.env.txt`). Add:

```dotenv
SOC_API_KEY=demo-key-2026
GEMINI_API_KEY=
```

| Variable | Purpose |
| --- | --- |
| `SOC_API_KEY` | Shared key used to authenticate requests to the backend's scanner API. Choose your own value. The example is for local testing only. |
| `GEMINI_API_KEY` | Google Gemini API key used by the backend to analyze findings. Leave blank if not using AI analysis. |
| `SCANNER_API_KEY` | Frontend environment variable; must match `SOC_API_KEY`. Set it in PowerShell as described below. |
| `SCANNER_API_URL` | Frontend environment variable; specifies the backend base URL. Defaults to `http://localhost:8000/api/v1`. |

To enable Gemini, visit [Google AI Studio](https://aistudio.google.com/apikey), create an API key and paste its value after `GEMINI_API_KEY=` in `backend/.env`.

Do not commit real API keys or share them in screenshots. Use a strong unique SOC key outside a local demo, and replace the example key consistently in the commands below if you choose a different value.

## 3. Start the backend

Open File Explorer, navigate to the extracted project's `backend` folder, click the address bar, type `powershell`, and press Enter. Alternatively, open PowerShell from the project root and run `cd backend`.

Confirm that you are in the correct folder:

```powershell
dir
```

The listing should include `app` and `requirements.txt`.

Install the backend dependencies (first run only, or when dependencies change):

```powershell
python -m pip install -r requirements.txt
```

Start the API server:

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The terminal should report that Uvicorn is running on `http://127.0.0.1:8000`. **Leave this PowerShell window open while using the dashboard.**

Verify the backend by opening either of these addresses in your browser:

- Health check: http://127.0.0.1:8000/api/v1/health
- Swagger API documentation: http://127.0.0.1:8000/docs

The health endpoint should return a healthy status. The default SQLite database is created automatically at `backend/data/soc_events.db`. No separate database server is needed for local testing.

If the backend reports that `SOC_API_KEY` is missing, stop it with `Ctrl+C`, verify the `.env` file, and explicitly set the key in the same PowerShell session before restarting:

```powershell
$env:SOC_API_KEY = "demo-key-2026"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Restart the backend after changing its API keys. Existing environment variables can take precedence over `.env` values.

## 4. Run the frontend dashboard

Open a **second** PowerShell window inside the `scanner frontend` folder (use File Explorer's address bar as above). Keep the backend terminal running.

Set the frontend configuration for the current PowerShell session:

```powershell
$env:SCANNER_API_KEY = "demo-key-2026"
$env:SCANNER_API_URL = "http://127.0.0.1:8000/api/v1"
```

### Option A: Run from source

Run the included launcher:

```powershell
.\run.bat
```

It creates a virtual environment if needed, installs the frontend dependencies, and opens the dashboard. Alternatively, install and launch manually:

```powershell
python -m pip install -r requirements.txt
python main.py
```

### Option B: Build a Windows desktop executable

From the `scanner frontend` folder, run:

```powershell
.\build_exe.bat
```

The script installs frontend dependencies and PyInstaller, verifies imports, and builds the executable. After a successful build, launch it from the same configured PowerShell session:

```powershell
& ".\dist\MCPScanner\MCPScanner.exe"
```

To launch it later directly from File Explorer or a desktop shortcut, save the frontend environment variables for your Windows user account:

```powershell
setx SCANNER_API_KEY "demo-key-2026"
setx SCANNER_API_URL "http://127.0.0.1:8000/api/v1"
```

These settings apply to new processes, not the current terminal. Sign out and back in if File Explorer does not pick them up. Then double-click:

```text
scanner frontend\dist\MCPScanner\MCPScanner.exe
```

Keep the accompanying `_internal` folder next to the executable. You can right-click the executable and create a desktop shortcut. The executable packages only the frontend; the backend must still be started separately. Rebuild it after modifying frontend source files.

## 5. Run a test demonstration

An empty database initially displays **No scan results yet**. This is normal.

### A. Simulated MCP scan

1. Open the dashboard.
2. Enter `demo://test-server` in the **Server path or URL** field.
3. Click **New scan**.
4. Select the new server card and inspect the overview, severity breakdown, findings and evidence.

The application generates four simulated findings, submits them through the real backend API, and refreshes the dashboard. The same demo target is designed to avoid duplicate demo findings. Use a new name, such as `demo://test-server-2`, to create another demo server.

| Finding | Severity | Points |
| --- | --- | ---: |
| Excessive administrative permissions | Critical | 40 |
| Unauthorized file access | High | 25 |
| Insufficient input validation | Medium | 10 |
| Verbose error messages | Low | 3 |
| **Total** | **Critical** | **78/100** |

The tool names, static analysis and sandbox evidence in this demonstration are synthetic. The API communication, storage, scoring and frontend display are real.

### B. Real HTTP URL check (local test server)

To demonstrate a real check without scanning a third-party website, open a **third** PowerShell window and start a local HTTP server in an empty temporary directory:

```powershell
$demoFolder = Join-Path $env:TEMP "MCPScanner-HTTP-Demo"
New-Item -ItemType Directory -Force -Path $demoFolder | Out-Null
Set-Location $demoFolder
Set-Content -Path index.html -Value '<h1>MCP Scanner local HTTP demo</h1>'
python -m http.server 8080 --bind 127.0.0.1
```

Keep this server running. In the dashboard:

1. Enter `http://127.0.0.1:8080/` and click **New scan**.
2. Select the newly added server card (the overview may still be showing another server).
3. Review the generated observations, risk score and evidence.

This performs a real HTTP GET and checks the response headers without reading the response body or following redirects. The current checks cover plain HTTP, missing HSTS on HTTPS, Content Security Policy, X-Content-Type-Options, Referrer-Policy and explicit anti-framing headers. HTTPS requests use normal certificate and hostname validation. The basic Python HTTP server normally produces five observations (one medium and four low), for a score of 22/100; actual results depend on the returned headers.

Only check systems you own or have authorization to assess. Enter a final `http://` or `https://` URL that returns a successful HTTP response; URLs with credentials, query strings or fragments are rejected. Redirects and error responses are not scored. Each HTTP target displays the latest completed HTTP check, and older records remain in the database. Missing headers are configuration observations, not proof of exploitability; a low score is not proof that a website is secure.

Stop the local test server with `Ctrl+C` when finished.

## 6. Run Gemini AI analysis (optional)

Make sure `GEMINI_API_KEY` is configured in the backend and restart it if necessary. After generating demo findings:

1. Open http://127.0.0.1:8000/docs.
2. Click **Authorize**, enter your `SOC_API_KEY`, authorize and close the dialog.
3. Expand `GET /api/v1/scanner/findings`, click **Try it out**, then **Execute**.
4. Find a demo finding and note its integer database `id` (not its text `finding_id`).
5. Expand `POST /api/v1/scanner/findings/{finding_db_id}/analyze`, click **Try it out**, enter that integer ID, and click **Execute**.
6. Check the response's `status` field for `completed`. Repeat for the other demo findings if desired.
7. Close and reopen the dashboard to retrieve the saved AI analysis.

The AI risk score is calculated from analyzed findings only. It remains separate from the scanner score, and is not displayed until completed AI severities are available. Failed analysis requests do not remove the original finding. Gemini availability, model access, network connectivity and quota can affect the results. Do not submit confidential data; backend sanitization does not guarantee removal of every secret.

## 7. Risk scoring and dashboard features

The frontend groups stored findings by their `target` field. Severity weights are Critical = 40, High = 25, Medium = 10 and Low = 3. The weights are summed and capped at 100. The headline severity is the most severe individual finding, not a numerical score threshold. The UI accepts severity labels or numbers interpreted on a 0–10 scale. The AI score uses the same weights for findings with available AI severity assessments.

The dashboard includes server comparisons, scanner and AI risk scores, severity breakdown, pipeline status, individual findings, evidence, and day/night mode. Pipeline indicators reflect stored evidence; they do not independently prove that the scanner ran. HTTP results are identified separately from MCP findings.

## 8. Backend API reference

Local base URL: `http://127.0.0.1:8000/api/v1/scanner`. All scanner endpoints require the `X-API-Key` header with the configured SOC key.

| UI action / integration | Backend endpoint | Purpose |
| --- | --- | --- |
| Load dashboard | `GET /api/v1/scanner/findings` | Retrieve stored findings, grouped by target in the UI |
| New scan (demo or HTTP) | `POST /api/v1/scanner/findings` | Store frontend-generated findings and HTTP check metadata |
| Retrieve one finding | `GET /api/v1/scanner/findings/{id}` | Retrieve an original stored finding |
| Request AI analysis | `POST /api/v1/scanner/findings/{id}/analyze` | Run Gemini analysis separately |
| AI notes and recommendations | `GET /api/v1/scanner/findings/{id}/analyses` | Retrieve saved analyses; UI uses the newest completed result |

The New scan button does not call a dedicated backend scan endpoint. Demo generation and HTTP checks run in the frontend, and the existing findings API is used for storage. The external MCP scanner should use the same API contract when integrated.

See [MCP scanner API contract](docs/backend/MCP_SCANNER_API.md), [backend API documentation](docs/backend/api-documentation.md), [architecture](docs/backend/architecture.md), and [database schema](docs/backend/database-schema.md) for more details.

## 9. Run backend automated tests (optional)

Open PowerShell inside `backend` after installing the requirements:

```powershell
python -m pytest
```

These tests cover backend behavior. They are not a substitute for testing the desktop executable or integrating the actual MCP scanner.

## 10. Troubleshooting

| Problem | Solution |
| --- | --- |
| `Could not open requirements file` | Run the command inside the appropriate `backend` or `scanner frontend` directory. Use `dir` to confirm. |
| Python or pip is not recognized | Install Python or select an installed compatible Python interpreter. |
| `No API key set` | Set `SCANNER_API_KEY` before opening the frontend. If using `setx`, launch from a new session or sign out and back in. |
| HTTP 503 | Configure `SOC_API_KEY` in the backend and restart it. |
| HTTP 401 | Ensure `SCANNER_API_KEY` and `SOC_API_KEY` match exactly. |
| Cannot reach backend | Verify the backend terminal is still running and the URL ends with `/api/v1`. Open the health endpoint in your browser. |
| No scan results yet | Generate a demo or HTTP check; reopen the dashboard after submitting findings externally. |
| New scan only accepts demo URLs | Confirm that the latest HTTP-enabled frontend is installed, then rebuild the executable if applicable. |
| HTTP check fails | Enter the final successful URL directly, without query strings, credentials or fragments; verify connectivity and HTTPS certificate validity. |
| AI risk score is blank | Configure Gemini and explicitly request analyses for saved findings. |
| Gemini response status is `failed` | Verify API key, model availability, internet access and quota. Original findings remain saved. |
| Executable fails with an import error | Use the complete updated frontend folder (including `scanner_ui/theme.py`) and rerun `build_exe.bat`. Keep the `_internal` folder beside the executable. |

## 11. Shut down

Close the dashboard. Press `Ctrl+C` in the backend PowerShell window and, if running, the local HTTP test server window. Saved findings remain in SQLite for the next session. Do not commit the local database or `.env` containing secrets.

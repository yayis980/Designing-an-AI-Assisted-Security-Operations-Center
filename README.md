# Designing an AI-Assisted Security Operations Center

## Project Overview

This CPSC 491 Senior Capstone project develops an AI-assisted Security Operations Center (SOC) for identifying and analyzing potential security vulnerabilities in Model Context Protocol (MCP) servers.

The system combines security findings, AI-assisted threat analysis, and a graphical dashboard to help users understand security risks and recommended mitigation actions.

## Project Structure

```text
CPSC490-Senior Capstone/
├── backend/
│   ├── app/
│   │   ├── ai/
│   │   ├── api/
│   │   ├── database/
│   │   └── main.py
│   ├── docs/
│   ├── evaluation/
│   ├── tests/
│   └── requirements.txt
├── frontend/
│   ├── scanner_ui/
│   ├── main.py
│   ├── requirements.txt
│   ├── run.bat
│   └── build_exe.bat
├── .env
├── .gitignore
└── README.md
```

## Main Components

### Backend

The backend is implemented using Python and FastAPI.

Its responsibilities include:

- Receiving and validating MCP scanner findings.
- Storing security findings in SQLite.
- Sending sanitized findings to Google Gemini for AI-assisted analysis.
- Generating structured threat assessments and recommended actions.
- Protecting MCP scanner endpoints using API-key authentication.
- Preserving scanner findings when AI analysis fails.

### Frontend

The frontend uses PySide6 to provide a graphical interface.

It displays:

- Scanned MCP servers.
- Security findings and severity classifications.
- Available scanner evidence.
- Gemini-generated security assessments.
- Recommended security actions.
- Aggregate risk scores.

## Installation

### 1. Install Backend Dependencies

From the project root:

```powershell
python -m pip install -r backend/requirements.txt
```

### 2. Configure Environment Variables

Create a `.env` file in the project root.

Configure the following values:

```env
GEMINI_API_KEY=your_gemini_api_key
SOC_API_KEY=your_generated_soc_api_key
```

Never commit API keys to GitHub.

### 3. Start the Backend

From the project root:

```powershell
python -m uvicorn app.main:app --reload --app-dir backend --host 127.0.0.1 --port 8000
```

The FastAPI documentation is available at:

`http://127.0.0.1:8000/docs`

### 4. Install Frontend Dependencies

Open a second terminal in the project root:

```powershell
python -m pip install -r frontend/requirements.txt
```

### 5. Configure Frontend Authentication

In the second terminal:

```powershell
$env:SCANNER_API_URL = "http://127.0.0.1:8000/api/v1"
```

Set `SCANNER_API_KEY` to the same value as the backend's `SOC_API_KEY`.

Keep the key private.

### 6. Launch the Frontend

```powershell
cd frontend
python main.py
```

The MCP Scanner interface will open and retrieve stored findings from the backend.

## MCP Scanner API

The backend provides the following endpoints:

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/scanner/findings` | Submit a scanner finding |
| GET | `/api/v1/scanner/findings` | Retrieve findings |
| GET | `/api/v1/scanner/findings/{id}` | Retrieve a specific finding |
| POST | `/api/v1/scanner/findings/{id}/analyze` | Request Gemini analysis |
| GET | `/api/v1/scanner/findings/{id}/analyses` | Retrieve saved AI analyses |

All scanner endpoints require the `X-API-Key` header.

For additional information, see:

`backend/docs/MCP_SCANNER_API.md`

## Testing

Run the backend test suite from the project root:

```powershell
python -m pytest backend/tests -v
```

The backend has passed 38 automated tests covering Gemini analysis, scanner input validation, authentication, database persistence, and failure handling.

## Current Development Status

The backend and frontend have been integrated and tested successfully using simulated MCP security findings.

Remaining work includes:

- Connecting the actual MCP scanner to the backend.
- Verifying integration with Wazuh monitoring.
- Completing full-system integration and security testing.
- Improving scan execution and progress reporting.

The frontend's New Scan functionality is not yet connected to an actual scanning service. Dashboard pipeline indicators are derived from available finding data and do not independently confirm execution of all scanner stages.

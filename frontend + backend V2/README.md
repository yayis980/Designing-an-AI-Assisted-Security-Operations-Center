# Designing-an-AI-Assisted-Security-Operations-Center
The intended approach to this problem is an MCP server scanner that can cover most bases: MCP server code, permissions, and runtime behavior to name a few. This scanner will look for vulnerabilities, patterns in behavior, and changes in expected behavior to report on them. Vulnerabilities will be sorted by threat levels.


## Running the front end and back end together

1. Start the backend (from `backend/`): `uvicorn app.main:app --port 8000`
2. Start the UI (from `scanner frontend/`): `python main.py`

The UI has no built-in data. Everything it shows comes from the backend's MCP scanner endpoints
(documented in `docs/backend/MCP_SCANNER_API.md`). Every request needs the `X-API-Key` header, so set
`SCANNER_API_KEY` (same value as `SOC_API_KEY` in `backend/.env`) before starting the UI.

| UI action | Backend endpoint | Where the data comes from |
|---|---|---|
| Load the dashboard | `GET /api/v1/scanner/findings` | Stored scanner findings, grouped into servers by their `target` field |
| AI notes and recommendations | `GET /api/v1/scanner/findings/{id}/analyses` | Saved Gemini analyses (newest completed one is shown) |
| "New scan" button | none yet | The backend has no scan endpoint, so the button reports that |

Scanner results get into the database through `POST /api/v1/scanner/findings`, and Gemini analysis is
requested with `POST /api/v1/scanner/findings/{id}/analyze`.
The UI turns `scanner_severity` into Critical / High / Medium / Low (words as-is, numbers read as a 0-10 score).
An empty database shows an empty dashboard. To use another backend address, set `SCANNER_API_URL`.

\## Final Integrated SOC Setup



The finalized SOC dashboard integrates Wazuh security monitoring,

Cisco MCP Scanner findings, and Gemini AI analysis through a

shared FastAPI backend and SQLite database.



Use the frontend and backend inside:

`front + backend updated + nightmode`



\### 1. Configure API Keys



Navigate to the finalized backend directory.



Copy `.env.example` to `.env` if `.env` does not already exist,

and configure the following variables:



\- SOC\_API\_KEY: Team-defined backend authentication key.

\- SCANNER\_API\_KEY: Must match SOC\_API\_KEY.

\- GEMINI\_API\_KEY: Valid Google Gemini API key.

\- SCANNER\_API\_URL: http://127.0.0.1:8000/api/v1



Do not commit the actual .env file to GitHub.



\### 2. Start the Backend



From the repository root:



```powershell

cd "front + backend updated + nightmode/backend"

python -m pip install -r requirements.txt



$env:SOC\_API\_KEY = python -c "from dotenv import dotenv\_values; print(dotenv\_values('.env').get('SOC\_API\_KEY') or '')"



$env:GEMINI\_API\_KEY = python -c "from dotenv import dotenv\_values; print(dotenv\_values('.env').get('GEMINI\_API\_KEY') or '')"



python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

```



API documentation:

http://127.0.0.1:8000/docs



\### 3. Start the Frontend



Open a separate PowerShell terminal in the repository root.



```powershell

cd "front + backend updated + nightmode/scanner frontend"

python -m pip install -r requirements.txt



$env:SCANNER\_API\_URL = "http://127.0.0.1:8000/api/v1"



$env:SCANNER\_API\_KEY = python -c "from dotenv import dotenv\_values; print(dotenv\_values('../backend/.env').get('SOC\_API\_KEY') or '')"



python main.py

```



\### 4. Configure Wazuh



Start the Wazuh Ubuntu Server VM using VirtualBox.



The automatic forwarding script and configuration template are

located in `integrations/wazuh/`.



From the repository root, transfer the script to Ubuntu:



```powershell

scp -P 2222 ./integrations/wazuh/custom-soc wazuhadmin@127.0.0.1:\~/custom-soc

```



Inside Ubuntu, install the script:



```bash

sudo install -o root -g wazuh -m 750 \~/custom-soc /var/ossec/integrations/custom-soc

```



Add the integration block from `ossec-integration.xml.example`

to `/var/ossec/etc/ossec.conf` inside an existing ossec\_config

section. Replace the API key placeholder with your SOC\_API\_KEY.



If the integration already exists, update it instead of adding

a duplicate.



Validate and restart Wazuh:



```bash

sudo /var/ossec/bin/wazuh-integratord -t

sudo systemctl restart wazuh-manager

```



Monitor automatic alert forwarding:



```bash

sudo journalctl -t wazuh-soc -f

```



HTTP 201 confirms successful alert delivery.



Open Wazuh Monitoring in the SOC dashboard and select

Refresh alerts to view the stored security events.



\### 5. Cisco MCP Scanner



Follow the instructions in

\[Cisco\_MCP\_Scanner\_Setup.md](Cisco\_MCP\_Scanner\_Setup.md)

to execute scans and submit findings through the scanner bridge.



Scanner findings and Gemini analyses are displayed in the

same dashboard as Wazuh security events.



\### Verified Functionality



\- Automatic Wazuh security alert forwarding

\- Windows endpoint monitoring

\- FastAPI backend communication

\- SQLite event storage

\- Cisco MCP Scanner static scanning

\- Scanner bridge integration

\- Gemini AI security analysis

\- Scanner and AI risk score comparison

\- Unified dashboard with day and night modes



\### Current Limitations



\- The New scan dashboard button is not connected to scanner execution.

\- Cisco scans are currently initiated through the command line.

\- Wazuh alerts require a manual dashboard refresh.

\- Runtime sandbox scanning has not been verified.

\- Automatic alert delivery requires the backend to be running.

\- The local integration does not provide durable retries for failed deliveries.



The current configuration is intended for local development

and demonstration rather than production deployment.


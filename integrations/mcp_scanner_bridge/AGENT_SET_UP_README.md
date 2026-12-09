# Windows 11 Wazuh Agent Setup

This project uses a Windows 11 test agent (`win11-lab`) to send Windows events to our Ubuntu Wazuh Manager in VirtualBox.

## Requirements

- Wazuh Manager **4.14.10** running in the `WazuhTest` Ubuntu VM.
- Windows 11 with an Administrator PowerShell session.
- VirtualBox Adapter 1 using NAT with these **TCP** port-forwarding rules:

| Host IP | Host port | Ubuntu guest IP | Guest port | Purpose |
| --- | --- | --- | --- | --- |
| `127.0.0.1` | `1514` | `10.0.2.15` | `1514` | Agent events |
| `127.0.0.1` | `1515` | `10.0.2.15` | `1515` | Agent enrollment |

## Install on Windows

Check that both forwarded ports are reachable:

```powershell
Test-NetConnection 127.0.0.1 -Port 1514
Test-NetConnection 127.0.0.1 -Port 1515
```

Download [Wazuh Agent 4.14.10](https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.10-1.msi), then install from **Administrator PowerShell**:

```powershell
Start-Process msiexec.exe -Wait -ArgumentList '/i "C:\PATH\TO\wazuh-agent-4.14.10-1.msi" /qn WAZUH_MANAGER=127.0.0.1 WAZUH_REGISTRATION_SERVER=127.0.0.1 WAZUH_AGENT_NAME=win11-lab'
Start-Service wazuhsvc
Get-Service wazuhsvc
```

Replace `C:\PATH\TO\` with the downloaded MSI location. If the agent is already installed, do not reinstall it.

## Verify event collection

In **Wazuh Dashboard → Agents/Endpoints**, confirm `win11-lab` is **Active** (agent ID `001`, Windows 11, version `4.14.10`).

Create a harmless test Application event in **Administrator PowerShell**:

```powershell
eventcreate /T ERROR /ID 100 /L APPLICATION /SO WazuhAgentTest /D "TEST ONLY - Wazuh Windows agent verification"
```

In **Threat Hunting → Events**, look for `agent.name:win11-lab AND rule.id:60602`. The test produced the **Windows application error event** alert (rule `60602`, level `9`).

## Notes

- The Manager and Windows agent must both be running to communicate.
- This is a **local lab demonstration**, not a publicly accessible Wazuh deployment.


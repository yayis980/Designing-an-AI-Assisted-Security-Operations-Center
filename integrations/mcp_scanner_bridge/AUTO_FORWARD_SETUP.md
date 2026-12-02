# Automatic Cisco MCP Scanner -> Wazuh delivery (Windows to VirtualBox Ubuntu)

The `forward_to_wazuh.py` helper **uses the existing `cisco_to_soc.py` converter**. It sends scanner-positive JSONL findings over SSH to the monitored Wazuh file. It never runs a scan, sends backend API requests, installs Wazuh, or changes Wazuh configuration.

Verified earlier: `/var/log/mcp-scanner/events.jsonl` is monitored by Wazuh JSON Logcollector and rule `100151` alerts on HIGH findings. Keep the Wazuh Manager and `wazuh-logcollector` running. These events are not findings from live servers until you scan an authorized real MCP endpoint.

## First-time configuration

### 1. On Ubuntu (via SSH) allow the SSH user to append to the one collector file

First check that the account and group exist:

```bash
id wazuhadmin
getent group wazuh
ls -l /var/log/mcp-scanner/events.jsonl
```

If `getent group wazuh` reports a group, execute:

```bash
sudo chown wazuhadmin:wazuh /var/log/mcp-scanner/events.jsonl
sudo chmod 640 /var/log/mcp-scanner/events.jsonl
sudo -u wazuhadmin test -w /var/log/mcp-scanner/events.jsonl && echo WRITE_OK
sudo /var/ossec/bin/wazuh-control status | grep logcollector
```

The Wazuh group retains read access; only `wazuhadmin` can append as owner. This does not expose the file to all users. If the file gets rotated/recreated or ownership changes, recheck permissions before further delivery. For a production deployment, prefer a separate restricted ingestion service account rather than `wazuhadmin`.

### 2. On Windows PowerShell, make an SSH key (do not overwrite an existing key)

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.ssh" | Out-Null
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\id_ed25519_wazuh" -C "wazuh-mcp-bridge"
```

Set a passphrase if you can use `ssh-agent`. For unattended runs, use an appropriately protected automation key. **Never share the private key or commit it to GitHub.**

Copy the **public** key onto the VM using your existing SSH password once:

```powershell
Get-Content "$env:USERPROFILE\.ssh\id_ed25519_wazuh.pub" | ssh -p 2222 wazuhadmin@127.0.0.1 "umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys"
```

Confirm noninteractive SSH and file write permission:

```powershell
ssh -T -i "$env:USERPROFILE\.ssh\id_ed25519_wazuh" -p 2222 -o BatchMode=yes wazuhadmin@127.0.0.1 "test -w /var/log/mcp-scanner/events.jsonl && echo WRITE_OK"
```

If key has a passphrase and isn't loaded into ssh-agent, `BatchMode=yes` will reject prompting. Load the key into `ssh-agent` rather than removing protection where possible.

## Run from `integrations\mcp_scanner_bridge` in Windows PowerShell

Dry run:

```powershell
python forward_to_wazuh.py sample_cisco_report.json
```

Send the **synthetic** sample (one alert):

```powershell
python forward_to_wazuh.py sample_cisco_report.json --send
```

Rerunning the same command skips previously delivered event hashes. If you intentionally need to repeat the alert for testing, append `--force` (can create duplicates). The local delivery record lives under `~/.mcp_scanner_bridge/wazuh_sent.json`, not in Git.

If your team backend is running and the `SOC_API_KEY` environment variable is configured, the following **separate command** sends the findings to FastAPI:

```powershell
python cisco_to_soc.py sample_cisco_report.json --post
```

For a **real** scan of an authorized MCP server, generate a Cisco raw report and replace `sample_cisco_report.json` with your own report file:

```powershell
python forward_to_wazuh.py cisco-results.json --send
python cisco_to_soc.py cisco-results.json --post
```

The bridge sends **positive findings only**, so 0 sent does not prove a scan completed or was safe. No scan scheduling is included; this helper automates **delivery after a report is generated**. Back up your setup notes and monitor `wazuh-logcollector` uptime; the process previously stopped unexpectedly.

## Troubleshooting

- `Permission denied` (SSH): verify authorized key, passphrase/agent, port 2222, and `ssh -p 2222 wazuhadmin@127.0.0.1`.
- `Permission denied` (remote file): check `/var/log/mcp-scanner/events.jsonl` ownership using `ls -l`; the SSH account must have write access.
- `No alert`: check `sudo /var/ossec/bin/wazuh-control status | grep logcollector` and the Wazuh Dashboard Threat Hunting filter `rule.id:100151` (for HIGH findings).
- `0 positive findings`: scanner report contains no mapped positive findings; verify scan completed separately.
- If SSH delivery exits nonzero, the helper doesn't mark any events sent. A network disconnect **after** a remote append but **before** SSH acknowledges it can still cause duplicate alerts on retry; exactly-once delivery would require a server-side ingestion service or dedupe logic.

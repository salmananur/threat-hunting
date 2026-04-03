# Threat Hunt — Unauthorized TOR Usage

**Platform:** Microsoft Defender for Endpoint (MDE) / Microsoft Sentinel  
**Log Sources:** DeviceFileEvents, DeviceProcessEvents, DeviceNetworkEvents  
**Endpoint:** vm-threat-proj  
**User:** salman  
**Date:** 2026-03-29  

---

## Scenario

Management flagged unusual encrypted traffic patterns and connections to known TOR entry nodes in network logs. Anonymous internal reports indicated employees discussing methods to access restricted sites during business hours. The objective was to determine whether TOR was installed and actively used, identify the responsible user, and notify management if confirmed.

---

## Hypothesis

An employee downloaded and executed the TOR Browser on a managed workstation to bypass network security controls during business hours.

---

## IoC Discovery Plan

1. `DeviceFileEvents` — identify TOR-related file creation or copy events
2. `DeviceProcessEvents` — identify installation execution and browser launch
3. `DeviceNetworkEvents` — identify outbound connections over known TOR ports (9001, 9030, 9050, 9150, etc.)

---

## Hunt Queries

### 1. File Events — TOR-Related Files
```kql
DeviceFileEvents
| where FileName has "tor"
| where DeviceName == "vm-threat-proj"
| where TimeGenerated >= todatetime('2026-03-29T13:57:02.5176614Z')
| project TimeGenerated, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
```

### 2. Process Events — Installer Execution
```kql
DeviceProcessEvents
| where DeviceName == "vm-threat-proj"
| where ProcessCommandLine contains "tor-browser-windows-x86_64-portable-15.0.8.exe"
| project TimeGenerated, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
```

### 3. Process Events — TOR and Firefox Execution
```kql
DeviceProcessEvents
| where DeviceName == "vm-threat-proj"
| where FileName has_any ("tor.exe", "firefox.exe", "tor-browser.exe")
| project TimeGenerated, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
| order by TimeGenerated desc
```

### 4. Network Events — TOR Port Connections
```kql
DeviceNetworkEvents
| where DeviceName == "vm-threat-proj"
| where InitiatingProcessAccountName != "system"
| where InitiatingProcessFileName in ("tor.exe", "firefox.exe")
| where RemotePort in ("9001", "9030", "9040", "9050", "9051", "9150", "80", "443")
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath
| order by Timestamp desc
```

---

## Chronological Event Timeline

| Time (UTC) | Event | Detail |
|---|---|---|
| 07:57:02 | Installer downloaded | `tor-browser-windows-x86_64-portable-15.0.8.exe` created in Downloads |
| 08:00:12 | Silent install executed | Launched with `/S` flag — no UI, suppressed prompts |
| 08:00:24–29 | Files extracted to Desktop | `tor.exe`, `firefox.exe`, `.lnk` shortcut created |
| 08:01:34 | Firefox (TOR Browser) launched | `C:\Users\salman\Desktop\Tor Browser\Browser\firefox.exe` |
| 08:01:47 | `tor.exe` started | SOCKS5 proxy bound to `127.0.0.1:9150`, ControlPort `9151` |
| 08:02:01 | First external connections | `tor.exe` → `64.65.62.101:443` (directory/guard negotiation) |
| 08:02:03 | First TOR circuit confirmed | `tor.exe` → `74.215.154.5:9001` — `ConnectionSuccess` |
| 08:02:15 | Browser traffic routed through TOR | `firefox.exe` → `127.0.0.1:9150` — `ConnectionSuccess` |
| 08:02:21–54 | Additional relay connections | Mix of `ConnectionFailed` and `ConnectionSuccess` on port 9001 |
| 08:03:16–57 | Active browsing over TOR | Continued relay contacts with associated URLs |
| 08:09:01 | Last observed activity | 19 total firefox.exe content processes spawned |

---

## Key Artifacts

| Artifact | Value |
|---|---|
| Installer SHA256 | `9e944e98ccb25186b9fd851938648d18ea2d65d77fd758383c5605abac9f1d04` |
| tor.exe SHA256 | `5d7797c72d7eae405d6b2054d94c53494861eb1169d8a1b276775aa48dc94fd7` |
| firefox.exe SHA256 | `26d8707490c85f80561b9410c310ca891b461f9471758a98ea6f6cdf43ff92f2` |
| First relay IP | `74.215.154.5:9001` at 08:02:03 UTC |
| SOCKS proxy | `127.0.0.1:9150` confirmed active at 08:02:15 UTC |
| Install path | `C:\Users\salman\Desktop\Tor Browser\` |
| Active usage window | 08:01:34–08:09:01 UTC (~7.5 minutes) |
| Content processes | 19 firefox.exe instances observed |

---

## Findings

TOR Browser was downloaded, silently installed, and actively used by user `salman` on `vm-threat-proj` during business hours. The `/S` silent install flag and use of a portable build — which requires no system-level installation and produces no expected registry writes — indicate deliberate awareness of detection risk.

The full execution chain was confirmed across all three log sources: download → silent install → extraction → browser launch → circuit establishment → sustained browsing.

No lateral movement, credential access, or data exfiltration artifacts were identified within the scope of the four log sources queried. Browsing content is unresolvable due to TOR encryption.

---

## MITRE ATT&CK Mapping

| Technique | ID |
|---|---|
| Proxy: Multi-hop Proxy | T1090.003 |
| Ingress Tool Transfer | T1105 |
| System Binary Proxy Execution | T1218 |

---

## Response

- Endpoint `vm-threat-proj` isolated
- User `salman`'s direct manager notified

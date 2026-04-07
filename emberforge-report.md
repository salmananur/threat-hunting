# Incident Report — Operation EMBERFORGE: SOURCE LEAK

| Field | Detail |
|-------|--------|
| **Classification** | TLP:WHITE — Portfolio / Training Exercise |
| **Environment** | law-cyber-range (Microsoft Sentinel) |
| **Incident Window** | 2026-01-30 21:00 UTC — 2026-01-31 00:00 UTC |
| **Affected Hosts** | EC2AMAZ-B9GHHO6, EC2AMAZ-16V3AU4, EC2AMAZ-EEU3IA2 (DC) |
| **SIEM** | Microsoft Sentinel — KQL queries against `EmberForgeX_CL` |

---

## 1. Executive Summary

A targeted intrusion compromised the EMBERFORGE environment on 2026-01-30 beginning at 21:20 UTC. The attacker delivered a malicious DLL packaged inside an ISO file to a user workstation, achieving code execution without triggering SmartScreen. From initial access, the attacker escalated privileges, moved laterally to two servers and the Domain Controller, extracted the Active Directory database (ntds.dit), exfiltrated sensitive source code via a cloud storage tool, and established multiple persistence mechanisms before clearing event logs on the DC.

The operation exhibited deliberate, targeted behaviour. The victim user was specifically named in the delivery artefact, and the attacker demonstrated familiarity with the environment throughout.

---

## 2. Attack Timeline

| Time (UTC) | Host | Activity |
|------------|------|----------|
| 21:20 | Workstation | User opens Edge — reviewing delivered content |
| 21:23 | Workstation | 7-Zip installer downloaded and executed from staging server |
| 21:24 | Workstation | Archive extracted to `Downloads\EmberForge_Review\` |
| 21:27 | Workstation | `rundll32.exe` loads `D:\review.dll` — initial execution |
| 21:32 | Workstation | First process injection: `rundll32 → notepad.exe` |
| 21:34 | Workstation | Domain enumeration (whoami, ipconfig, net user, net group) |
| 21:37 | Workstation | Scheduled task `WindowsUpdate` created for persistence |
| 21:56 | Workstation | `update.exe` drops and injects into `spoolsv.exe` (SYSTEM) |
| 22:08 | Server 1 | Lateral movement via PsExec-style remote execution |
| 22:10 | Server 1 | AnyDesk downloaded via certutil from staging server |
| 22:19 | Server 1 | AnyDesk running as SYSTEM — persistent remote access established |
| 22:38 | Server 1 | AnyDesk config modified for unattended access |
| 23:08 | Server 2 | rclone executed — cloud exfiltration initiated |
| 23:19 | DC | Lateral movement — first command: whoami |
| 23:34 | DC | vssadmin used to create Volume Shadow Copy |
| 23:35 | DC | ntds.dit copied from shadow copy |
| 23:38 | DC | Backdoor account `svc_backup` created and added to Domain Admins |
| 23:47 | DC | Scheduled task `WindowsUpdate` installed |
| 23:50 | DC | Security and System event logs cleared via wevtutil |

---

## 3. Initial Access

The attacker delivered a payload to user `lmartin` (Lisa Martin) via a file named to resemble a legitimate project review. The file was packaged inside an ISO container — a delivery method that bypasses Windows SmartScreen because mounted ISO contents do not carry the Mark-of-the-Web.

When Lisa opened the ISO, it mounted as drive `D:\` and exposed `review.dll`. Opening this file caused Windows to invoke `rundll32.exe` with the export `StartW`.

**Execution chain:** `explorer.exe > rundll32.exe > review.dll`

```kql
EmberForgeX_CL
| where EventCode_s == "1"
| where User_s == "EMBERFORGE\\lmartin"
| where todatetime(UtcTime_s) >= datetime(2026-01-30 21:00) and todatetime(UtcTime_s) < datetime(2026-01-31 00:00)
| where ParentImage_s contains "explorer"
| project UtcTime_s, ParentImage_s, Image_s, CommandLine_s
| sort by UtcTime_s asc
```

**Key result:**
```
"C:\Windows\System32\rundll32.exe" D:\review.dll,StartW
```

---

## 4. Execution and Privilege Escalation

### 4.1 Staged Tool Download

The DLL payload downloaded additional tools from attacker-controlled infrastructure at `sync.cloud-endpoint.net:8080`. The 7-Zip installer was retrieved and silently installed to support subsequent archiving and delivery operations.

```kql
EmberForgeX_CL
| where EventCode_s == "1"
| where todatetime(UtcTime_s) >= datetime(2026-01-30 21:27) and todatetime(UtcTime_s) < datetime(2026-01-31 00:00)
| where CommandLine_s contains "Invoke-WebRequest" or CommandLine_s contains "DownloadFile" or CommandLine_s contains "certutil"
| project UtcTime_s, Computer, Image_s, CommandLine_s
| sort by UtcTime_s asc
```

### 4.2 Process Injection

Two injection events captured via Sysmon EventCode 8 (CreateRemoteThread):

- `rundll32.exe → notepad.exe` at 21:32 — initial code migration
- `update.exe → spoolsv.exe` at 21:56 — elevation to SYSTEM context

```kql
EmberForgeX_CL
| where EventCode_s == "8"
| where todatetime(UtcTime_s) >= datetime(2026-01-30 21:27) and todatetime(UtcTime_s) < datetime(2026-01-31 00:00)
| project UtcTime_s, SourceImage_s, TargetImage_s
| sort by UtcTime_s asc
```

### 4.3 UAC Bypass

Registry hijack targeting the ms-settings COM handler. Two values written in quick succession:

```
HKU\...\ms-settings\shell\open\command\(Default)       -> payload path
HKU\...\ms-settings\shell\open\command\DelegateExecute -> (empty)
```

The empty `DelegateExecute` value signals Windows to treat the key as a COM server redirect, causing the auto-elevating binary to execute the attacker payload at High integrity without a UAC prompt.

```kql
EmberForgeX_CL
| where EventCode_s == "13"
| where todatetime(UtcTime_s) >= datetime(2026-01-30 21:27) and todatetime(UtcTime_s) < datetime(2026-01-31 00:00)
| where TargetObject_s contains "ms-settings"
| project UtcTime_s, Image_s, TargetObject_s, Details_s
| sort by UtcTime_s asc
```

---

## 5. Credential Access

### 5.1 LSASS Memory Dump

The attacker used a tool employing direct syscalls to avoid API-level monitoring — EventCode 10 process access events were not generated. The dump file was identified via EventCode 11 (file creation).

```kql
EmberForgeX_CL
| where EventCode_s == "11"
| where todatetime(UtcTime_s) >= datetime(2026-01-30 21:27) and todatetime(UtcTime_s) < datetime(2026-01-31 00:00)
| where TargetFilename_s endswith ".dmp" or TargetFilename_s contains "lsass"
| project UtcTime_s, Image_s, TargetFilename_s
```

### 5.2 NTDS.dit Extraction (Domain Controller)

The attacker used vssadmin to create a Volume Shadow Copy and copied ntds.dit, bypassing the file lock held by Active Directory. The shadow copy was deleted immediately after to remove evidence.

```
vssadmin create shadow /For=C:
copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\NTDS\ntds.dit C:\Windows\Temp\nyMdRNSp.tmp
vssadmin delete shadows /shadow="{0ed56514-fe1b-4ef9-a2b1-d468122c1920}" /Quiet
```

All domain account hashes are assumed compromised.

---

## 6. Lateral Movement

The attacker moved through the environment in three hops:

```
Workstation → EC2AMAZ-B9GHHO6 → EC2AMAZ-16V3AU4 → EC2AMAZ-EEU3IA2 (DC)
```

The initial method (NTLM authentication) failed repeatedly. The attacker pivoted to PsExec-style remote service execution — creating temporary services with randomised names and wrapping commands in self-deleting batch files:

```
C:\Windows\system32\cmd.exe /Q /c echo whoami ^> \\EC2AMAZ-16V3AU4\C$\__output_QoCDsxXQ
2^>^&1 > C:\Windows\pPrBLvAi.bat & C:\Windows\system32\cmd.exe /Q /c C:\Windows\pPrBLvAi.bat
& del C:\Windows\pPrBLvAi.bat
```

The workstation was configured as a distribution point via `net share`. `update.exe` was copied to each host via admin shares (C$). Domain Administrator credentials were passed in plaintext during drive mapping:

```
net use Z: \\10.1.173.145\tools /user:EMBERFORGE\Administrator EmberForge2024!
```

---

## 7. Exfiltration

Files were compressed using PowerShell's built-in `Compress-Archive` cmdlet (living-off-the-land — no third-party tools) then exfiltrated via rclone to an attacker-controlled cloud storage endpoint.

```kql
EmberForgeX_CL
| where EventCode_s == "3"
| where todatetime(UtcTime_s) >= datetime(2026-01-30 21:00) and todatetime(UtcTime_s) < datetime(2026-01-31 00:00)
| where Image_s contains "rclone"
| project UtcTime_s, Image_s, DestinationIp_s, DestinationPort_s
| sort by UtcTime_s asc
```

Plaintext rclone credentials were exposed in process command line arguments in at least one execution.

---

## 8. Persistence

| Mechanism | Host(s) | Detail |
|-----------|---------|--------|
| Scheduled Task | Workstation, DC | Name: `WindowsUpdate` — runs `update.exe` as SYSTEM on startup |
| AnyDesk | Server 1 | Silent install, unattended access enabled, password hash written to `system.conf` |
| Backdoor Account | DC (domain-wide) | `svc_backup` created and added to Domain Admins |
| Process Injection | Workstation | Beacon injected into `spoolsv.exe` as SYSTEM |

```kql
EmberForgeX_CL
| where EventCode_s == "1"
| where todatetime(UtcTime_s) >= datetime(2026-01-30 21:27) and todatetime(UtcTime_s) < datetime(2026-01-31 00:00)
| where CommandLine_s contains "schtasks" and CommandLine_s contains "/create"
| project UtcTime_s, Computer, CommandLine_s
| sort by UtcTime_s asc
```

---

## 9. Defence Evasion

- ISO delivery bypassed SmartScreen (Mark-of-the-Web not applied to mounted ISO contents)
- Direct syscalls for LSASS dumping bypassed API-level EDR hooks
- Process injection into legitimate processes (notepad, spoolsv) concealed malicious activity
- Temporary batch files used for remote execution were self-deleting
- Shadow copy deleted immediately after ntds.dit extraction
- Security and System event logs cleared on the DC: `wevtutil cl Security` / `wevtutil cl System`

> Sysmon telemetry survived the log clearing because it logs to its own channel (Microsoft-Windows-Sysmon/Operational). The attacker did not clear it, allowing near-complete reconstruction of DC activity.

---

## 10. Indicators of Compromise

| Type | Indicator | Context |
|------|-----------|---------|
| Domain | `sync.cloud-endpoint.net` | Attacker staging server |
| File | `D:\review.dll` | Initial malicious DLL |
| File | `C:\Users\Public\update.exe` | Dropped implant |
| File | `C:\Users\Public\rclone.exe` | Exfiltration tool |
| File | `C:\ProgramData\AnyDesk\system.conf` | Modified for unattended access |
| IP | `104.21.30.237` | C2 infrastructure |
| IP | `172.67.174.46` | C2 infrastructure (secondary) |
| Account | `svc_backup` | Attacker-created backdoor domain admin |
| Task | `WindowsUpdate` | Persistence scheduled task |
| Credential | `EmberForge2024!` | Domain Administrator password exposed in plaintext |

---

## 11. Containment and Remediation

### Immediate
- Isolate all three compromised hosts from the network
- Disable and delete `svc_backup` from Active Directory
- Block `sync.cloud-endpoint.net`, `104.21.30.237`, `172.67.174.46` at the perimeter
- Rotate the `EMBERFORGE\Administrator` password
- Rotate the `krbtgt` account password twice (48 hours apart) to invalidate any Kerberos tickets

### Short-Term
- Force password reset for all domain accounts — all hashes are assumed compromised
- Remove AnyDesk from all hosts; audit for any other remote access tools
- Delete `WindowsUpdate` scheduled tasks from all hosts
- Hunt for rclone.conf files that may contain cloud storage credentials
- Audit all Domain Admin group memberships

### Long-Term
- Deploy application control blocking execution from `C:\Users\Public` and `C:\ProgramData`
- Enable LSASS protection (RunAsPPL) and Credential Guard
- Block ISO/IMG file types at the mail gateway and web proxy
- Expand Sysmon coverage to forward EventCode 7045 from the Windows System log
- Enforce MFA on all privileged accounts and remote access solutions

---

## 12. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|--------|-----------|----------|
| Initial Access | T1566 — Phishing (ISO delivery) | `review.dll` inside ISO mounted as `D:\` |
| Execution | T1218.011 — Rundll32 | `rundll32.exe D:\review.dll,StartW` |
| Privilege Escalation | T1548.002 — UAC Bypass via fodhelper | `DelegateExecute` registry key |
| Defense Evasion | T1055 — Process Injection | `rundll32→notepad`, `update→spoolsv` |
| Credential Access | T1003.001 — LSASS Memory | Direct syscall dump |
| Credential Access | T1003.003 — NTDS | vssadmin + ntds.dit copy |
| Discovery | T1069 / T1087 | `net user /domain`, `net group "Domain Admins"` |
| Lateral Movement | T1021 — Remote Services | PsExec-style service execution |
| Collection | T1560.001 — Archive via Compress-Archive | PowerShell built-in compression |
| Exfiltration | T1567 — Exfil to Cloud Storage | rclone to attacker cloud endpoint |
| Persistence | T1053.005 — Scheduled Task | `WindowsUpdate` task on workstation and DC |
| Persistence | T1136.002 — Domain Account | `svc_backup` added to Domain Admins |
| C2 | T1071 — Application Layer Protocol | HTTPS to `104.21.30.237:443` |
| Impact | T1070.001 — Clear Windows Event Logs | `wevtutil cl Security` / `wevtutil cl System` on DC |

---

*Completed as part of the EMBERFORGE LIVEHunt 01 cyber range exercise.*

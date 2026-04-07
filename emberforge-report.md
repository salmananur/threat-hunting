# Incident Report — Operation EMBERFORGE: SOURCE LEAK

| Field | Detail |
|-------|--------|
| **Classification** | TLP:WHITE — Portfolio / Training Exercise |
| **Environment** | law-cyber-range (Microsoft Sentinel) |
| **Incident Window** | 2026-01-30 21:00 UTC — 2026-01-31 00:00 UTC |
| **Affected Hosts** | EC2AMAZ-B9GHHO6, EC2AMAZ-16V3AU4, EC2AMAZ-EEU3IA2 (DC) |
| **SIEM** | Microsoft Sentinel |

---

## 1. Executive Summary

A targeted intrusion compromised the EMBERFORGE environment. The attacker gained access through a malicious ISO file containing a DLL, which executed on a user workstation.

From there, the attacker escalated privileges, moved laterally across servers to the Domain Controller, accessed sensitive Active Directory data, and exfiltrated files using a cloud tool. Persistence mechanisms were established, and logs were cleared to hinder detection.

The attack followed a clear and deliberate sequence, indicating familiarity with the environment.

---

## 2. Attack Stages

### Initial Access

The attacker delivered a malicious ISO file to a user. When opened, it mounted as a drive and executed a DLL using `rundll32.exe`.

**Execution chain:**  
`explorer.exe → rundll32.exe → review.dll`

```kql
EmberForgeX_CL
| where EventCode_s == "1"
| where User_s == "EMBERFORGE\\lmartin"
| where ParentImage_s contains "explorer"
| project UtcTime_s, ParentImage_s, Image_s, CommandLine_s
| sort by UtcTime_s asc
```

---

### Execution & Privilege Escalation

After execution, the attacker downloaded tools and injected code into legitimate processes to elevate privileges and maintain control.

Key actions:
- Downloaded tools from external infrastructure
- Injected into `notepad.exe` and later `spoolsv.exe` (SYSTEM)
- Performed UAC bypass via registry modification

```kql
EmberForgeX_CL
| where EventCode_s == "8"
| project UtcTime_s, SourceImage_s, TargetImage_s
| sort by UtcTime_s asc
```

---

### Credential Access

The attacker obtained credentials from both memory and Active Directory.

Key actions:
- Dumped LSASS memory to extract credentials
- Created a shadow copy on the Domain Controller
- Copied `ntds.dit` (Active Directory database)

```kql
EmberForgeX_CL
| where EventCode_s == "11"
| where TargetFilename_s contains "lsass" or TargetFilename_s endswith ".dmp"
| project UtcTime_s, Image_s, TargetFilename_s
```

---

### Lateral Movement

The attacker moved across systems using remote execution techniques.

Key actions:
- Pivoted from workstation to servers and Domain Controller
- Used PsExec-style service creation for remote command execution
- Transferred tools via admin shares

```kql
EmberForgeX_CL
| where EventCode_s == "7045"
| project UtcTime_s, Computer, ServiceName_s
| sort by UtcTime_s asc
```

---

### Exfiltration

Data was compressed and exfiltrated to a cloud storage service.

Key actions:
- Used built-in compression (`Compress-Archive`)
- Exfiltrated data using `rclone`

```kql
EmberForgeX_CL
| where EventCode_s == "3"
| where Image_s contains "rclone"
| project UtcTime_s, Image_s, DestinationIp_s, DestinationPort_s
| sort by UtcTime_s asc
```

---

## 3. Impact

- Full compromise of Active Directory (all credentials assumed exposed)
- Unauthorized access across multiple systems
- Sensitive data exfiltration to external infrastructure
- Persistent backdoor access established
- Security logs cleared on Domain Controller

---

## 4. Indicators of Compromise (IOCs)

| Type | Indicator |
|------|----------|
| Domain | sync.cloud-endpoint.net |
| File | D:\review.dll |
| File | C:\Users\Public\update.exe |
| File | C:\Users\Public\rclone.exe |
| IP | 104.21.30.237 |
| IP | 172.67.174.46 |
| Account | svc_backup |
| Task | WindowsUpdate |

---

## 5. Remediation

### Immediate
- Isolate affected systems
- Remove `svc_backup` account
- Block known malicious domains and IPs
- Rotate all privileged credentials

### Short-Term
- Reset all domain user passwords
- Remove unauthorized tools (e.g., AnyDesk)
- Delete malicious scheduled tasks
- Audit privileged group memberships

### Long-Term
- Enforce MFA for privileged accounts
- Enable LSASS protection and Credential Guard
- Restrict execution from user-writable directories
- Block ISO-based delivery at email/web gateways
- Improve logging and monitoring coverage

---

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|--------|-----------|----------|
| Initial Access | T1566 — Phishing | Malicious ISO delivery |
| Execution | T1218.011 — Rundll32 | DLL execution via rundll32 |
| Privilege Escalation | T1548.002 — UAC Bypass | Registry modification |
| Defense Evasion | T1055 — Process Injection | Injection into legitimate processes |
| Credential Access | T1003.001 — LSASS | Memory dump |
| Credential Access | T1003.003 — NTDS | Shadow copy + ntds.dit |
| Discovery | T1069 / T1087 | Account enumeration |
| Lateral Movement | T1021 — Remote Services | PsExec-style execution |
| Collection | T1560.001 — Archive | Compress-Archive |
| Exfiltration | T1567 — Cloud Storage | rclone |
| Persistence | T1053.005 — Scheduled Task | WindowsUpdate task |
| Persistence | T1136.002 — Domain Account | svc_backup |
| Command & Control | T1071 | HTTPS communication |
| Impact | T1070.001 | Log clearing |

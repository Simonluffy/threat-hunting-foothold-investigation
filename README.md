# threat-hunting-foothold-investigation
Multi-stage threat hunting investigation in Elastic Stack covering SSH brute force, web exploitation, phishing, persistence, defense evasion, DNS tunneling, and command-and-control activity, mapped to MITRE ATT&CK.

# Threat Hunting: Foothold

## Hunting Suspicious Activities Indicating Initial User or Host Compromise

### Overview

This project documents a complete threat hunting investigation conducted in an enterprise-like environment using Elastic Stack. The objective was to identify indicators of compromise, reconstruct attacker activity, and correlate host and network telemetry across multiple attack stages.

The investigation covers the full attack lifecycle, from Initial Access to Command and Control, using data collected from Windows, Linux, Sysmon, Auditd, DNS, HTTP, and network traffic logs.

The hunting activities were performed using Elastic Stack (Winlogbeat, Filebeat, and Packetbeat), but the methodologies and investigative techniques are applicable to any SIEM platform such as Splunk, Microsoft Sentinel, QRadar, or Sumo Logic.

---

## Learning Objectives

Through this investigation, I developed practical threat hunting skills by:

- Identifying indicators of initial compromise.
- Correlating attacker actions across multiple telemetry sources.
- Distinguishing malicious activity from legitimate administrative behavior.
- Mapping observed techniques to the MITRE ATT&CK Framework.
- Reconstructing an attack timeline from disparate events.
- Identifying attacker infrastructure and Command & Control channels.

---

# Lab Environment

## Infrastructure

| Host     |   Operating System  |         Purpose          |
|----------|---------------------|--------------------------|
| JUMPHOST | Ubuntu 20.04        | Bastion host             |
| WEB01    | Ubuntu 20.04        | Public-facing web server |
| WKSTN-1  | Windows 10          | Employee workstation     |
| WKSTN-2  | Windows 10          | Employee workstation     |
| DC01     | Windows Server 2019 | Domain Controller        |

---

## Data Sources

### Filebeat

- Syslog
- Auditd
- Apache Logs

### Winlogbeat

- Windows Event Logs
- Sysmon Events

### Packetbeat

- DNS Traffic
- HTTP Traffic
- Network Connections

---

# Executive Summary

The investigation identified a multi-stage intrusion involving:

- SSH brute-force attacks
- Public-facing web application exploitation
- Phishing delivery
- PowerShell abuse
- LOLBAS execution
- Reverse shell deployment
- Windows Defender tampering
- Event log deletion
- Persistence mechanisms
- DNS tunneling
- HTTP Command & Control
- Discord-based Command & Control

Multiple compromised hosts were identified, including:

- JUMPHOST
- WEB01
- WKSTN-1
- WKSTN-2

The attacker successfully established persistence, evaded security controls, and maintained multiple Command & Control channels.

---

# Threat Hunting Findings

## Initial Access

### SSH Brute Force

The attacker performed a large number of SSH authentication attempts against JUMPHOST.

**Source IP:** 167.71.198.43

**Compromised Account:** dev

### Web Application Exploitation

The attacker used Gobuster to enumerate directories on WEB01 and discovered a vulnerable Gila CMS endpoint.

Observed activities included:

- Directory Enumeration
- PHP Code Injection
- Remote Command Execution

### Phishing Delivery

Several malicious files were identified:

- chrome.exe
- microsoft.hta
- update.exe
- update.lnk
- Update.zip

---

## Execution

### PowerShell Abuse

Suspicious PowerShell execution was identified, including:

- Encoded PowerShell commands
- Invoke-Empire payloads
- Download cradles

### LOLBAS Activity

The attacker abused trusted Windows binaries:

- certutil.exe
- regsvr32.exe
- mshta.exe

### Python Reverse Shell

A Python reverse shell script (`dev.py`) was downloaded and executed.

Observed behavior:

- Spawned cmd.exe
- Executed host reconnaissance commands
- Connected to 167.71.198.43:8080

---

## Defense Evasion

### Windows Defender Tampering

Observed commands:

```powershell
Set-MpPreference -DisableRealtimeMonitoring
```

```cmd
MpCmdRun.exe -RemoveDefinitions -All
```

### Log Deletion

Observed command:

```powershell
Clear-EventLog -LogName Security
```

### Process Injection

Observed:

```text
chrome.exe → explorer.exe
```

using CreateRemoteThread behavior.

---

## Persistence

### Registry Run Key Persistence

Registry path:

```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001\Depend\1
```

Payload:

```text
C:\Windows\Temp\installer.exe
```

### Scheduled Task Persistence

Task Name:

```text
Windows Update
```

Behavior:

- Executes every minute
- Downloads remote content
- Launches hidden PowerShell commands

---

## Command & Control

### DNS Tunneling

Domain:

```text
golge.xyz
```

Indicators:

- 2,191 unique subdomains
- TXT, MX, and CNAME records
- Hexadecimal-encoded data
- Direct communication with attacker-controlled DNS infrastructure

### Cloud Application C2

Platform:

```text
Discord
```

Observed Endpoint:

```text
gateway.discord.gg
```

Associated Malware:

```text
installer.exe
```

### HTTP Command & Control

Infrastructure:

```text
cdn.golge.xyz
```

Observed Endpoints:

```text
/admin/get.php
/login/process.php
/news.php
```

Both compromised hosts periodically communicated with these endpoints using PowerShell-based malware.

---

# Indicators of Compromise (IOCs)

## Infrastructure

### IP Addresses

```text
167.71.198.43
```

### Domains

```text
oneedirve.xyz
```

```text
golge.xyz
```

```text
cdn.golge.xyz
```

```text
gateway.discord.gg
```

### Malicious Files

```text
installer.exe
```

```text
dev.py
```

```text
chrome.exe
```

```text
microsoft.hta
```

```text
update.exe
```

```text
update.lnk
```

---

# MITRE ATT&CK Coverage

| Tactic              |          Techniques Observed           |
|---------------------|----------------------------------------|
| Initial Access      | T1110, T1078, T1190, T1566             |
| Execution           | T1059, T1059.001, T1059.003, T1059.006 |
| Persistence         | T1053.005, T1547.001                   |
| Defense Evasion     | T1562, T1055, T1070                    |
| Discovery           | T1033, T1016, T1083                    |
| Command and Control | T1071, T1071.001, T1071.004, T1102     |

---

# Attack Timeline

```text
SSH Brute Force
       │
       ▼
Initial Access
       │
       ├── WEB01 Exploitation
       ├── Phishing Delivery
       ▼
Malware Execution
       │
       ├── PowerShell
       ├── Certutil
       ├── Regsvr32
       ├── Mshta
       └── Python Reverse Shell
       ▼
Defense Evasion
       │
       ├── Disable Defender
       ├── Process Injection
       └── Clear Event Logs
       ▼
Persistence
       │
       ├── Registry Run Keys
       └── Scheduled Tasks
       ▼
Command & Control
       │
       ├── DNS Tunneling
       ├── Discord C2
       └── HTTP C2
```

---

# Skills Demonstrated

- Threat Hunting
- Elastic Stack
- Endpoint Investigations
- Network Traffic Analysis
- DNS Analysis
- PowerShell Analysis
- Sysmon Analysis
- MITRE ATT&CK Mapping
- IOC Identification
- Malware Behavioral Analysis
- Attack Timeline Reconstruction
- Incident Investigation

---

# Conclusion

This investigation demonstrated how a threat actor can leverage multiple attack vectors to compromise an environment, establish persistence, evade detection, and maintain command and control through several communication channels.

The investigation successfully reconstructed the complete attack chain by correlating host-based and network-based telemetry, allowing identification of attacker infrastructure, malware artifacts, persistence mechanisms, and active command-and-control channels.

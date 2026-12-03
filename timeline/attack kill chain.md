┌──────────────────────────────────────────┐
│          ATTACKER INFRASTRUCTURE         │
└──────────────────────────────────────────┘

167.71.198.43
│
├── SSH Bruteforce Source
├── DNS Nameserver
├── Reverse Shell Listener (:8080)
└── Web Attack Source

oneedirve.xyz
│
└── Malware Hosting

golge.xyz
│
├── DNS Tunneling
└── DNS Command & Control

cdn.golge.xyz
│
└── HTTP Command & Control

gateway.discord.gg
│
└── Cloud-Based Command & Control

                │
                ▼

┌──────────────────────────────────────────┐
│              INITIAL ACCESS              │
└──────────────────────────────────────────┘

1. SSH Brute Force against JUMPHOST
   └── Source: 167.71.198.43
   └── Successful login using account: dev

2. Public-Facing Application Exploitation
   └── Gobuster Enumeration
   └── Discovery of /gila endpoint
   └── PHP Code Injection
   └── Remote Code Execution on WEB01

3. Phishing Delivery
   ├── chrome.exe
   ├── microsoft.hta
   ├── update.exe
   ├── Update.zip
   └── update.lnk

                │
                ▼

┌──────────────────────────────────────────┐
│                EXECUTION                 │
└──────────────────────────────────────────┘

4. LOLBAS Abuse

   certutil.exe
   └── Downloads installer.exe

   regsvr32.exe
   └── Executes remote SCT script

   mshta.exe
   └── Executes encoded PowerShell

5. PowerShell Execution

   ├── Encoded Commands
   ├── Invoke-Empire
   └── Empire Agent Deployment

6. Python Execution

   python3.exe
   └── Executes C:\Windows\Tasks\dev.py

7. Reverse Shell Creation

   dev.py
   ├── Spawns cmd.exe
   ├── Executes system commands
   └── Connects to 167.71.198.43:8080

                │
                ▼

┌──────────────────────────────────────────┐
│            DEFENSE EVASION               │
└──────────────────────────────────────────┘

8. Disable Security Controls

   Set-MpPreference
   └── DisableRealtimeMonitoring

9. Remove Defender Signatures

   MpCmdRun.exe
   └── RemoveDefinitions -All

10. Process Injection

   chrome.exe
   └── Injects into explorer.exe

11. Log Clearing

   Clear-EventLog -LogName Security

                │
                ▼

┌──────────────────────────────────────────┐
│               PERSISTENCE                │
└──────────────────────────────────────────┘

12. Registry Persistence

HKLM\SOFTWARE\Microsoft\Windows\
CurrentVersion\RunOnceEx\0001\Depend\1

   └── C:\Windows\Temp\installer.exe

13. Scheduled Task Persistence

Task Name:
   Windows Update

Execution:
   Every minute

PowerShell:
   IEX (New-Object Net.WebClient)
   DownloadString(...)

                │
                ▼

┌──────────────────────────────────────────┐
│           COMMAND & CONTROL              │
└──────────────────────────────────────────┘

14. DNS Tunneling

WKSTN-1
│
├── nslookup.exe
├── 2191 unique subdomains
├── TXT / MX / CNAME records
└── golge.xyz

15. Cloud Application C2

WKSTN-1
│
└── installer.exe
    └── gateway.discord.gg

16. HTTP C2

WKSTN-1
WKSTN-2
│
└── cdn.golge.xyz
    ├── /admin/get.php
    ├── /login/process.php
    └── /news.php

                │
                ▼

┌──────────────────────────────────────────┐
│               IMPACT                     │
└──────────────────────────────────────────┘

Confirmed Compromised Assets

├── JUMPHOST
├── WEB01
├── WKSTN-1
└── WKSTN-2

Observed Capabilities

├── Remote Code Execution
├── PowerShell Execution
├── Malware Deployment
├── Reverse Shell
├── Empire Agent
├── Persistence
├── Defense Evasion
├── DNS C2
├── HTTP C2
└── Discord C2
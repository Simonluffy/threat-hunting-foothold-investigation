## Hunt Scenario 6 - Defense Impairment: Windows Defender Tampering and Process Injection

### Objective

Identify attempts by an attacker to disable security controls and evade detection mechanisms after gaining execution on a compromised host.

### Data Source

| Source | Index |
| :--- | :--- |
| Sysmon Process Creation | `winlogbeat-*` |
| Sysmon Process Access | `winlogbeat-*` |
| Event IDs | `1`, `8`, `10` (Various) |
| Date Investigated | `2023-07-03` |

---

### Investigation Part 1 - Windows Defender Tampering

#### Hunting Hypothesis

A threat actor may attempt to disable or weaken Windows Defender protections before deploying additional payloads or maintaining persistence.

#### Query

```text
host.name: WKSTN-* AND (*DisableRealtimeMonitoring* OR *RemoveDefinitions*)
```

#### Fields Reviewed

- `winlog.computer_name`
- `user.name`
- `process.parent.command_line`
- `process.name`
- `process.command_line`

#### Findings

The investigation revealed multiple attempts to tamper with Windows Defender on:

```text
WKSTN-1.threathunting.thm
```

Two particularly important actions were observed:

**1. Disabling Real-Time Monitoring:**

```powershell
Set-MpPreference -DisableRealtimeMonitoring $true
```

**2. Removing Defender Signatures:**

```text
MpCmdRun.exe -RemoveDefinitions -All
```

#### Evidence

![Disabling Security Software](disabling-security-software-set-MPPreference-and-MpCmdRun.exe.jpg)

#### Correlation Analysis

##### Correlation with `installer.exe`

Previously identified malicious executable `C:\Windows\Temp\installer.exe` was observed spawning processes involved in Defender tampering.

**Observed relationship:**

```text
     installer.exe
           │
           ▼
        cmd.exe
           │
           ▼
      PowerShell
           │
           ▼
   Set-MpPreference
```

This directly links the malware execution stage with security control impairment.

##### Correlation with Python Reverse Shell

Earlier investigations revealed:

```text
         dev.py
           │
           ▼
     python3.11.exe
           │
           ▼
        cmd.exe
      (PID 1832)
```

The same command shell was later associated with:

```text
MpCmdRun.exe -RemoveDefinitions -All
```

This demonstrates attacker interaction through the reverse shell identified during the Execution phase.

#### Security Impact

These commands can:
- reduce malware detection capability;
- remove antivirus signatures;
- permit execution of additional payloads;
- decrease visibility for defenders.

---

### Investigation Part 2 - Process Injection Detection

#### Hunting Hypothesis

Attackers may inject malicious code into legitimate Windows processes to evade detection and blend with normal system activity.

#### Query

```text
host.name: WKSTN-* AND winlog.event_id: 8
```

*(Note: Sysmon Event ID `8` corresponds to `CreateRemoteThread`)*

#### Findings

Most events involved normal Windows processes such as `dwm.exe` and `csrss.exe`. However, one event stood out:

**Suspicious Injection Activity:**
- **Source Process:** `C:\Users\clifford.miller\Downloads\chrome.exe`
- **Target Process:** `C:\Windows\explorer.exe`
- **User:** `THREATHUNTING\clifford.miller`

---

#### Evidence

![Execution Through Process Injection](execution-through-process-injection.jpg)

#### Analysis

Earlier investigations identified `chrome.exe` as a suspicious file downloaded through Chrome.

The same executable now attempts to interact with `explorer.exe` through a `CreateRemoteThread` operation. This behavior is strongly associated with process injection.

#### Why This Matters

Attackers inject code into trusted processes because:
- Defender trusts legitimate Windows processes.
- Security tools may attribute activity to Explorer instead of the malware.
- Injected payloads become harder to detect.

**Typical goals include:**
- stealth;
- credential theft;
- persistence;
- command-and-control communication.

---

### Attack Chain Correlation

The investigation now reveals a coherent attack progression:

```text
  Phishing Email / Malicious Download
                  │
                  ▼
     chrome.exe / microsoft.hta /
             update.exe
                  │
                  ▼
              Execution
                  │
                  ▼
            LOLBAS Abuse
    (certutil, regsvr32, mshta)
                  │
                  ▼
     Empire PowerShell Activity
                  │
                  ▼
        Python Reverse Shell
              (dev.py)
                  │
                  ▼
     Windows Defender Disabled
                  │
                  ▼
         Process Injection
    (chrome.exe → explorer.exe)
```

---

### MITRE ATT&CK Mapping

| Tactic | Technique | ID |
| :--- | :--- | :--- |
| Defense Evasion | Impair Defenses | `T1562` |
| Defense Evasion | Disable or Modify Tools | `T1562.001` |
| Defense Evasion | Indicator Removal on Host | `T1070` |
| Defense Evasion | Process Injection | `T1055` |
| Defense Evasion | CreateRemoteThread | `T1055.001` |

---

### Threat Hunter Assessment

The investigation identified deliberate attempts to weaken endpoint protections and conceal malicious activity.

Evidence demonstrates that the compromised workstation **WKSTN-1** executed commands to disable Windows Defender monitoring and remove antivirus signatures. These actions correlate directly with previously identified malicious components, including **installer.exe** and the **dev.py reverse shell**.

Additionally, a suspicious executable (`chrome.exe`) downloaded by the user performed process injection into `explorer.exe`, indicating an effort to evade detection and maintain execution within a trusted Windows process.

- **Confidence Level:** High
- **Impact:** Confirmed host compromise with active defense evasion techniques.
- **Affected Host:** `WKSTN-1.threathunting.thm`

---

## Hunt Scenario 7 - Log Deletion Attempts

### Objective

Identify attempts to erase Windows Event Logs and reduce forensic visibility after system compromise.

### Data Source

| Source | Index |
| :--- | :--- |
| Windows Event Logs | `winlogbeat-*` |
| Event ID | `1102` |
| Date Investigated | `2023-07-03` |

---

### Hunting Hypothesis

After obtaining command execution on a compromised workstation, an attacker may attempt to delete Windows Event Logs to hide malicious activity and hinder incident response efforts.

---

### Investigation Query

```text
host.name: WKSTN-* AND winlog.event_id: 1102
```

#### Selected Fields

- `winlog.computer_name`
- `user.name`
- `process.name`
- `process.command_line`

---

### Findings

The investigation revealed a Windows Event Log clearing event on:
- **Host:** `WKSTN-1.threathunting.thm`
- **User:** `clifford.miller`
- **Event ID:** `1102` *(specifically triggered when a Windows Event Log is cleared)*

#### Evidence

![Log Deletion Attempts](log-deletion-attempts.jpg)

---

### Further Investigation

Using **View Surrounding Documents**, additional events associated with the deletion activity were reviewed.

The surrounding events revealed the following command:

```powershell
Clear-EventLog -LogName Security
```

#### Evidence

![Log Deletion Command](log-deletion-attempts-deletion-command.jpg)

#### Analysis

The command explicitly targets **Security Event Logs**, which contain:
- login events;
- account activity;
- privilege escalation evidence;
- authentication failures;
- malicious command execution traces.

Deleting the Security log is a common anti-forensics technique used to impair incident investigations.

---

### Correlation With Previous Findings

The deletion activity occurred on the same compromised system where multiple malicious behaviours had already been identified:

- **Initial Access:**
  - Download of `chrome.exe`
  - Download of `microsoft.hta`
- **Execution:**
  - Empire PowerShell activity
  - `certutil` download
  - `regsvr32` abuse
  - `mshta` execution
- **Command & Control:**
  - Reverse shell (`dev.py`)
  - Connection to `167.71.198.43:8080`
- **Defense Evasion:**
  - Windows Defender disabled
  - Defender signatures removed
- **New Finding:**
  - Security logs deleted

---

### MITRE ATT&CK Mapping

| Tactic | Technique | ID |
| :--- | :--- | :--- |
| Defense Evasion | Indicator Removal on Host | `T1070` |
| Defense Evasion | Clear Windows Event Logs | `T1070.001` |

---

### Threat Hunter Assessment

The investigation confirmed deliberate log clearing activity on **WKSTN-1**.

The command:

```powershell
Clear-EventLog -LogName Security
```

was executed after multiple stages of compromise had already occurred.

This behavior is highly indicative of an attacker attempting to destroy forensic evidence and reduce the ability of defenders to reconstruct the attack timeline.

The activity significantly increases confidence that:
- the host is fully compromised;
- the adversary has interactive control of the workstation;
- anti-forensics actions are underway.

# 🛡️ SIEM Deployment, Sysmon Telemetry & Threat Hunting Lab (Wazuh v4.14)

## 1. Executive Summary
This project documents the end-to-end deployment, hardening, and telemetry engineering of a centralized **Wazuh v4.14 SIEM/XDR** environment built on **Ubuntu 24.04.5 LTS**. 

Beyond basic log collection, this lab focuses on **deep endpoint visibility and threat hunting readiness**: configuring full JSON log archiving (`wazuh-archives-*`) via Filebeat, deploying **Sysinternals Sysmon (v15.22)** on Windows 10, deploying **Sysmon for Linux (v1.5.3)** with Microsoft MSTIC rules on Ubuntu, and ingesting granular process/image-load telemetry mapped to the **MITRE ATT&CK®** framework.

* **SIEM Platform:** Wazuh v4.14 (Manager, Indexer, Dashboard, Filebeat)
* **Server OS:** Ubuntu 24.04.5 LTS (`192.168.31.130` / `192.168.31.133`)
* **Monitored Endpoints:**
  * **Windows 10 Workstation (`Wazuh-Windows` / `172.23.11.247`):** Wazuh Agent v4.14.7 + Sysmon v15.22
  * **Ubuntu Linux Endpoint (`UbuntuHost` / `192.168.31.131`):** Wazuh Agent v4.14.7 + Sysmon for Linux v1.5.3

---

## 2. Lab Architecture & Telemetry Pipeline

    +-----------------------------------------------------------------------+
    |               WAZUH CENTRAL SERVER (Ubuntu 24.04.5 LTS)               |
    |  - Wazuh Manager v4.14 (/var/ossec/etc/ossec.conf -> logall_json=yes) |
    |  - Filebeat (/etc/filebeat/filebeat.yml -> archives: enabled=true)    |
    |  - Wazuh Indexer & Dashboard (wazuh-alerts-* & wazuh-archives-*)      |
    +-----------------------------------+-----------------------------------+
                                        |
                    Encrypted Agent Telemetry (TCP 1514 / 1515)
                                        |
             +--------------------------+--------------------------+
             |                                                     |
             v                                                     v
    +-----------------------------------+       +-----------------------------------+
    |   ENDPOINT 01: Windows 10         |       |   ENDPOINT 02: Ubuntu Linux       |
    |   - Wazuh Agent v4.14.7           |       |   - Wazuh Agent v4.14.7           |
    |   - Sysinternals Sysmon v15.22    |       |   - Sysmon for Linux v1.5.3       |
    |   - Channel: Microsoft-Windows-   |       |   - Config: MSTIC collect-all.xml |
    |     Sysmon/Operational            |       |   - Auth / Syslog / Auditd        |
    +-----------------------------------+       +-----------------------------------+

---

## 3. Implementation & Configuration Workflow

### 3.1 Wazuh Central Server Installation (Ubuntu 24.04.5 LTS)
Deployed the all-in-one Wazuh v4.14 stack (Manager, Indexer, Dashboard) via the official installation assistant and verified HTTPS web interface availability on port `443/TCP`.

### 3.2 Enabling Full Raw Log Archiving for Threat Hunting
By default, Wazuh only indexes events that trigger an existing alert rule. To enable proactive **Threat Hunting** across all raw endpoint telemetry, full log archiving was enabled:
1. Edited `/var/ossec/etc/ossec.conf` on the Wazuh Manager to enable JSON archiving:

       <global>
         <jsonout_output>yes</jsonout_output>
         <alerts_log>yes</alerts_log>
         <logall>yes</logall>
         <logall_json>yes</logall_json>
       </global>

2. Enabled the `archives` module inside `/etc/filebeat/filebeat.yml` (`archives: enabled: true`) and restarted `wazuh-manager.service` and `filebeat.service` to stream raw events into the `wazuh-archives-4.x-*` index.

### 3.3 Multi-OS Agent Deployment
* **Windows 10 Agent (`v4.14.7`):** Installed via PowerShell (`msiexec.exe`) pointing to `WAZUH_MANAGER`, registered the agent, and verified the `WazuhSvc` service state.
* **Ubuntu Linux Agent (`v4.14.7`):** Deployed via `.deb` package (`dpkg -i`), configured manager IP registration, and enabled the `wazuh-agent` systemd daemon.

### 3.4 Sysmon Telemetry Engineering (Windows & Linux)
* **Windows Sysmon (`v15.22`):**
  * Installed Sysmon with a custom schema `4.90` configuration (`.\Sysmon.exe -i .\sysmonconfig.xml`).
  * Configured the Windows Wazuh Agent (`C:\Program Files (x86)\ossec-agent\ossec.conf`) to ingest the Sysmon event channel:

        <localfile>
          <location>Microsoft-Windows-Sysmon/Operational</location>
          <log_format>eventchannel</log_format>
        </localfile>

  * Restarted the Windows Wazuh service and validated event ingestion in the SIEM.
* **Sysmon for Linux (`v1.5.3`):**
  * Registered the Microsoft package repository on Ubuntu, installed `sysmonforlinux`, and loaded the official Microsoft MSTIC configuration (`sudo sysmon -i collect-all.xml`) to capture process creation, network connections, and file system telemetry on Linux.

---

## 4. Telemetry Validation & SOC Threat Hunting Results

Using the **Wazuh Dashboard (`Discover`)**, custom DQL queries (`sysmon`) were executed against the `wazuh-archives-*` index to verify high-fidelity endpoint telemetry:

* **Sysmon Service & Driver Monitoring (`Event ID 7045`):** Confirmed detection of service installation (`Sysmon.exe` running under `LocalSystem` with `auto start`).
* **Process & DLL Image Load Detection (`Sysmon Event ID 7`):** Verified real-time capture of PowerShell execution and module loading (`C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`), complete with signature validation (`Microsoft Windows`, `Signed: true`) and automatic **MITRE ATT&CK** rule tagging (`technique_id=T1059.001, technique_name=PowerShell`).

| Telemetry Source | Event ID / Channel | Security Value for SOC Analysts |
| :--- | :--- | :--- |
| **Windows Sysmon** | `Event ID 1` (Process Create) | Captures full command-line arguments, parent-child process trees, and file hashes |
| **Windows Sysmon** | `Event ID 7` (Image Loaded) | Detects DLL hijacking, reflective DLL injection, and PowerShell module loads (`T1059.001`) |
| **Windows Sysmon** | `Event ID 13` (Registry Value Set) | Identifies persistence mechanisms (`Run`/`RunOnce` keys) and defense evasion tampering |
| **Sysmon for Linux** | `collect-all.xml` (MSTIC) | Provides parity with Windows EDR telemetry for Linux processes, sockets, and file creation |

---

## 5. Key SOC Engineering Takeaways
* **Closing Visibility Gaps:** Standard Windows/Linux logs miss critical attacker behaviors (such as parent-child process relationships and unsigned DLL loads). Integrating Sysmon across both OS families closes this gap.
* **Threat Hunting Readiness:** Enabling `logall_json` and `wazuh-archives-*` ensures that even if an attack bypasses existing detection rules, analysts retain full forensic telemetry to hunt retroactively.

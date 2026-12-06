# 🚨 Network Intrusion Detection & Prevention Lab (Snort IDS/IPS on Parrot OS)

## 1. Executive Summary
This project demonstrates the deployment, configuration, custom rule engineering, and live attack validation of **Snort (v2.9.7.0)** operating in both **IDS (Detection)** and **IPS (Active Prevention)** modes on **Parrot OS**. 

Using an isolated virtual lab environment (`172.16.0.0/24`), custom detection and prevention signatures were authored in `local.rules` and validated against simulated network attacks—including a **TCP SYN Flood DoS** launched via **Metasploit** and unauthorized **SSH connection attempts**—followed by packet-level forensic verification using `tshark`.

* **IDS/IPS Engine:** Snort v2.9.7.0 GRE
* **Sensor OS:** Parrot OS (`172.16.0.197` / interface `enp0s3`)
* **Target / Attacker VM:** Metasploitable Linux (`172.16.0.181`)
* **Validation Tools:** Metasploit Framework (`msfconsole`), OpenSSH, `tshark`

---

## 2. Lab Topology & Network Configuration

    +-------------------------------------------------------------------+
    |                PARROT OS — SNORT IDS/IPS SENSOR                   |
    |  - IP Address: 172.16.0.197 (Interface: enp0s3)                   |
    |  - Monitored Subnet (HOME_NET): 172.16.0.0/24                     |
    |  - Custom Signatures: /etc/snort/rules/local.rules                |
    |  - Packet & Alert Logging: /var/log/snort/                        |
    +---------------------------------+---------------------------------+
                                      |
                         Internal Lab Network (172.16.0.0/24)
                                      |
                                      v
    +-------------------------------------------------------------------+
    |             METASPLOITABLE VM — ATTACKER & TARGET                 |
    |  - IP Address: 172.16.0.181                                       |
    |  - Role 1: Target for Metasploit SYN Flood on Port 80/TCP         |
    |  - Role 2: Source for Unauthorized SSH Attempts to 172.16.0.197   |
    +-------------------------------------------------------------------+

---

## 3. Deployment & Configuration Workflow

### 3.1 Repository & Package Setup on Parrot OS
1. Configured Ubuntu Focal APT repositories in `/etc/apt/sources.list` and imported the required GPG signing keys (`3B4FE6ACC0B21F32` and `871920D1991BC93C`) to resolve `NO_PUBKEY` repository verification errors.
2. Installed Snort (`sudo apt install snort`) and verified the engine build (`snort --version`).

### 3.2 Core Engine Configuration (`/etc/snort/snort.conf`)
* Defined the protected network scope:

      ipvar HOME_NET 172.16.0.0/24
      ipvar EXTERNAL_NET any

* Enabled custom site-specific rulesets:

      include $RULE_PATH/local.rules

---

## 4. Custom Snort Rule Engineering (`local.rules`)

Three custom rules were authored inside `/etc/snort/rules/local.rules` to cover reconnaissance/egress policy monitoring, volumetric DoS threshold detection, and active IPS connection blocking:

    # Rule 1: Egress ICMP Ping Monitoring (SID 1000001)
    alert icmp 172.16.0.0/24 any -> 8.8.8.8 any (msg:"ICMP traffic to 8.8.8.8 detected"; sid:1000001; rev:1;)

    # Rule 2: Volumetric TCP SYN Flood Detection (SID 100002)
    alert tcp any any -> 172.16.0.181 80 (msg:"SYN Flood attack detected"; flags:S; threshold:type both, track by_dst, count 1000, seconds 10; sid:100002; classtype:attempted-dos;)

    # Rule 3: Active IPS Prevention — Block Unauthorized SSH to Parrot Sensor (SID 1000003)
    reject tcp any any -> 172.16.0.197 22 (msg:"Blocked SSH connection attempt"; sid:1000003; rev:1;)

### Rule Logic Breakdown
* **Thresholding (`SID 100002`):** Filters strictly for TCP packets with only the `SYN` flag set (`flags:S`) targeting port `80` and triggers an alert when packet volume exceeds `1,000` packets within a `10-second` window (`track by_dst`).
* **Active Prevention (`SID 1000003`):** Uses the `reject` action rather than passive `alert`, actively terminating unauthorized inbound TCP port `22` connections with a TCP `RST` packet while logging the attempt.

---

## 5. Attack Simulation & Detection Validation

Snort was launched in console alert and binary packet logging mode:

    sudo snort -A console -l /var/log/snort -i enp0s3 -c /etc/snort/snort.conf

### Scenario A: TCP SYN Flood Simulation (Metasploit)
Launched the `auxiliary/dos/tcp/synflood` module against `172.16.0.181:80`:

    msf6 > use auxiliary/dos/tcp/synflood
    msf6 auxiliary(dos/tcp/synflood) > set RHOST 172.16.0.181
    msf6 auxiliary(dos/tcp/synflood) > exploit

* **Snort Console Output:** Immediately generated high-priority DoS alerts at 10-second intervals:

      03/19-15:31:14.209499 [**] [1:100002:0] SYN Flood attack detected [**] [Classification: Attempted Denial of Service] [Priority: 2] (TCP) 218.66.75.248:37770 -> 172.16.0.181:80
      03/19-15:31:23.690824 [**] [1:100002:0] SYN Flood attack detected [**] [Classification: Attempted Denial of Service] [Priority: 2] (TCP) 218.66.75.248:20752 -> 172.16.0.181:80

### Scenario B: Active IPS Blocking of Unauthorized SSH
Attempted an SSH connection from the Metasploitable host (`172.16.0.181`) to the Parrot OS sensor (`172.16.0.197`):

    msfadmin@metasploitable:~$ ssh evanstog@172.16.0.197
    Write failed: Connection reset by peer

* **Snort IPS Console Output:** Triggered `SID 1000003` and immediately injected a TCP `RST` packet to drop the session:

      03/19-15:48:47.217534 [**] [1:1000003:1] Blocked SSH connection attempt [**] [Priority: 0] (TCP) 172.16.0.181:44360 -> 172.16.0.197:22

### Scenario C: Packet Capture Forensic Verification (`tshark`)
Inspected the captured binary log (`/var/log/snort/snort.log`) via `tshark -r snort.log`, confirming both the spoofed-source `[SYN]` flood packets hitting port `80` and the final `[RST]` packet (`172.16.0.181 -> 172.16.0.197:22 [RST]`) enforcing the IPS block.

### 5.1 Visual Evidence & Packet Analysis

#### Custom Snort Signatures (`local.rules`)
![Custom Snort Rule 1 - ICMP](./01-snort-local-rules.png)

![Custom Snort Rule 2 - SYN Flood](./01-snort-local-rules_2.png)

![Custom Snort Rule 3 - SSH Reject](./01-snort-local-rules_3.png)

#### Active IPS SSH Rejection (`SID 1000003`)
![Snort IPS SSH Alert](./02-snort-ips-ssh-block.png)

![SSH Connection Reset by Peer](./02-snort-ips-ssh-block_2.png)

#### Forensic Packet Verification (`tshark -r snort.log`)
![Tshark Packet Capture](./03-tshark-packet-capture.png)

---

## 6. MITRE ATT&CK® Mapping

| Attack Scenario | Snort Rule Action | MITRE ATT&CK Technique |
| :--- | :--- | :--- |
| **TCP SYN Flood (`msfconsole`)** | `alert` (`SID 100002` — Threshold DoS) | `T1498.001` — Network Denial of Service: Direct Network Flood |
| **Unauthorized SSH Access** | `reject` (`SID 1000003` — TCP Reset) | `T1021.004` — Remote Services: SSH / `T1110` — Brute Force |
| **External ICMP Probing** | `alert` (`SID 1000001` — Egress Check) | `T1016` — System Network Configuration Discovery |

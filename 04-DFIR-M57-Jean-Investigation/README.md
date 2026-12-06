# 🔍 Digital Forensics & Incident Response (DFIR) Report: Case M57-Jean

## 1. Executive Summary & Case Information
This forensic investigation was conducted to examine the corporate workstation disk image of **Jean (CFO at M57.Biz)** following an unauthorized disclosure of sensitive employee PII (names, salaries, and Social Security Numbers). 

Through bit-stream integrity verification, NTFS file system analysis, Outlook PST email header forensics, document metadata inspection, and Windows Registry USB artifact extraction, the investigation ruled out external technical compromise (malware or remote intrusion) and conclusively attributed the data leak to a **targeted Spear Phishing / Business Email Compromise (BEC) attack**.

* **Case ID:** `M57-Jean`
* **Evidence Source:** Segmented EnCase Image (`nps-2008-jean.E01` / `.E02`) converted to Raw stream
* **Primary Forensic Tools:** AccessData FTK Imager, Autopsy (Email Parser, Recent Activity, PhotoRec Carver, Hash Lookup)
* **Root Cause Verdict:** Social Engineering / Email Spoofing (`Return-Path` mismatch)

---

## 2. Evidence Acquisition & Forensic Integrity

To uphold strict chain-of-custody and forensic soundness principles, all analysis was performed on a verified bit-stream copy without altering the original evidence:

| Verification Metric | Value |
| :--- | :--- |
| **Evidence File** | `nps-2008-jean.E01` (20,971,520 sectors) |
| **Computed & Stored MD5** | `78a52b5bac78f4e711607707ac0e3f93` (Verified Match) |
| **Computed SHA-1** | `ba7dc57e08bb6e3393aee15c713ae04feadcd181` |
| **Conversion Workflow** | Merged segmented `.E01`/`.E02` files into a continuous Raw image via **FTK Imager** to optimize unallocated space carving with **PhotoRec** |

---

## 3. Key Forensic Findings

### 3.1 Email Header Forensics & Spear Phishing Attribution (`outlook.pst`)
Inspection of Jean's Outlook PST container revealed two deceptive emails masquerading as internal requests from executive **Alison Smith (`alison@m57.biz`)**, alongside Jean's outbound reply containing the confidential spreadsheet (`m57biz.xls`):

* **Spoofed Email #1 (`Subject: background checks`):**
  * **Spoofed Display Header (`From`):** `alison@m57.biz`
  * **True SMTP Envelope Sender (`Return-Path`):** `<simsong@xy.dreamhostps.com>`
  * **Originating Mail Infrastructure (`Message-ID` / `Received`):** Routed through external DreamHost servers (`xy.dreamhostps.com` [`208.97.188.9`] -> `smarty.dreamhost.com` [`208.97.132.81`]), proving the message originated outside the corporate `m57.biz` mail server.
* **Spoofed Email #2 (`Subject: Please send me the information now`):**
  * **Sender Anomaly:** Displayed `alison@m57.biz` with an embedded external reply/address indicator `[mailto:tuckgorge@gmail.com]`.
  * **Social Engineering Lures:** Leveraged executive urgency (*"this VC guy is being very insistent"*), requested high-risk PII (names, salaries, SSNs), and explicitly instructed the victim not to quote the original email thread.

### 3.2 Document Metadata & NTFS Artifact Correlation (`m57biz.xls`)
Cross-referencing the internal OLE/Excel document properties of `m57biz.xls` against NTFS `$STANDARD_INFORMATION` MACB timestamps and Windows execution artifacts confirmed legitimate user interaction rather than automated malware exfiltration:

* **Internal Document Properties:**
  * **Original Author:** `Alison Smith` (Company: `M57.BIZ`)
  * **Content Created:** `2008-06-12 18:13`
  * **Last Saved By:** `Jean User` on `2008-07-20 04:28`
* **NTFS MACB Timestamps (Attachment Artifact):**
  * **Created / Modified / Accessed:** `2008-07-20 04:28:03 EEST` (`Changed: 04:28:04 EEST`) — matching the exact second Jean attached and transmitted the file via Outlook (`04:28:00`).
* **Host Execution Artifacts:** Confirmed interactive user session via Windows `Recent Documents`, `.lnk` shortcut artifacts, and `EXCEL.EXE` Prefetch entries. No anti-forensic timestamp manipulation (timestomping) or browser-based exfiltration artifacts were detected.

### 3.3 USB Device Registry Forensics (`SYSTEM` Hive)
Analysis of Windows Registry artifacts (`WINDOWS\system32\config\system`) via Autopsy's Recent Activity module identified a removable storage connection minutes prior to the email transmission:
* **Device:** `iCreate Technologies Corp. Flash Disk 256 MB` (`Device ID: 6&3855be95&0&1`)
* **Connection Timestamp:** `2008-07-20 04:26:18 EEST` (~1 minute and 42 seconds before the outbound email).
* **Forensic Assessment:** While temporally correlated with the document retrieval/editing session, no `.lnk` or ShellBag artifacts proved external exfiltration directly onto the USB drive; the primary confirmed exfiltration channel was outbound SMTP email.

---

## 4. Incident Timeline Reconstruction

| Timestamp (EEST) | Artifact Source | Event Description |
| :--- | :--- | :--- |
| **2008-06-12 18:13** | OLE Metadata (`m57biz.xls`) | Corporate spreadsheet initially created by `Alison Smith` |
| **2008-07-20 02:39** | `outlook.pst` Headers | Spoofed email (`background checks`) sent from external DreamHost server (`simsong@xy.dreamhostps.com`) |
| **2008-07-20 04:26:18** | Windows `SYSTEM` Registry | USB `Flash Disk 256 MB` (`iCreate Technologies`) connected to Jean's workstation |
| **2008-07-20 04:28:00** | `outlook.pst` / OLE Metadata | Jean opens, saves `m57biz.xls`, and emails it to the spoofed recipient (`RE: Please send me the information now`) |
| **2008-07-20 04:28:03** | NTFS File System | `m57biz.xls` attachment artifact written to disk (`MACB` timestamps aligned) |

### 4.1 Visual Forensic Artifacts

#### FTK Imager Bit-Stream Hash Verification
![FTK Imager Hash Verification](./01-ftk-imager-hash-verify.png)

#### Spoofed Email Header Analysis (`Return-Path` Mismatch)
![Autopsy Spoofed Email Headers](./02-autopsy-spoofed-headers.png)

#### Windows `SYSTEM` Hive USB Device Artifact
![Autopsy USB Registry Artifact](./03-autopsy-usb-registry-artifact.png)

---

## 5. SOC & Incident Response Remediation Recommendations
1. **Email Authentication Enforcement:** Implement strict **SPF**, **DKIM**, and **DMARC (`p=reject`)** policies on `m57.biz` to block external mail servers (`dreamhostps.com`, `gmail.com`) from spoofing internal executive display names.
2. **External Email Banner Tagging:** Configure mail gateway transport rules to prepend `[EXTERNAL]` warnings whenever an inbound email matches an internal employee's display name.
3. **Data Loss Prevention (DLP):** Deploy outbound email DLP rules to quarantine or require secondary approval for attachments containing SSNs, salary tables, or unencrypted `.xls`/`.xlsx` PII datasets.
4. **Security Awareness Training:** Conduct targeted executive/finance phishing simulations focusing on out-of-band verification for urgent financial or HR data requests.

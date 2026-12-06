# 📊 Information Security Risk Assessment: TrustBank (MAGERIT v3.0 & ISO/IEC 27002:2022)

## 1. Executive Summary
This project presents a structured qualitative and quantitative **Information Security Risk Assessment** conducted for a simulated financial institution (**TrustBank**) using the **MAGERIT v3.0** risk management methodology and the official **PILAR** risk analysis software suite.

The assessment covers the full risk management lifecycle: enterprise asset inventory and 6-dimensional valuation (Availability, Integrity, Confidentiality, Authenticity, Accountability, Personal Data), threat modeling across technical, physical, human, and GDPR/privacy vectors, and risk treatment mapping aligned with **ISO/IEC 27002:2022** security controls.

* **Target Organization:** TrustBank (`[base] TrustBank Network`)
* **Methodology & Framework:** MAGERIT v3.0 (Aligned with ISO 31000 & PDCA Cycle)
* **Risk Analysis Tool:** PILAR (`std_20251.pl5` INFOSEC Library)
* **Control Baseline:** ISO/IEC 27002:2022 (Organizational, People, Physical, and Technological Controls)

---

## 2. Asset Inventory & Valuation Matrix

Critical banking assets were modeled across core architectural layers and evaluated on a `1–10` criticality scale across six security dimensions (**A**vailability, **I**ntegrity, **C**onfidentiality, **Auth**enticity, **Acc**ountability, **P**ersonal **D**ata):

| Asset Code | Asset Name | Category / Layer | A | I | C | Auth | Acc | PD | Criticality Assessment |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`[INFO]`** | Customer Financial Records | Essential Information | 9 | 10 | 10 | 9 | 9 | 9 | **Crown Jewel** — Maximum confidentiality & integrity impact |
| **`[APP]`** | Online Banking Application | Software / Core Service | 10 | 10 | 10 | 10 | 9 | 9 | **Mission Critical** — Direct customer-facing availability & auth |
| **`[NTWRK]`** | Internal Network Infrastructure | Facilities / Communications | 10 | 10 | 10 | 10 | 9 | 9 | **Core Backbone** — Single point of failure for banking ops |
| **`[BACK]`** | Backup Servers | Hardware / Recovery | 10 | 9 | 8 | 6 | 8 | 4 | **High Availability** — Essential for disaster recovery (`RTO`/`RPO`) |
| **`[HW1]`** | Workstations & Devices | Hardware / Endpoints | 7 | 8 | 6 | 6 | 6 | 5 | **Medium-High** — Primary entry vector for phishing & malware |
| **`[PERS]`** | IT Administrators | Personnel (`[adm]`, `[sec]`, `[dba]`) | — | — | — | — | — | — | **Privileged Human Asset** — High insider/social engineering target |

---

## 3. Threat Modeling & Risk Identification

Using PILAR's threat catalog, each asset class was mapped against applicable threat vectors categorized by origin:
* **Deliberate Attacks (`[A]`):** Unauthorized access (`A.11`), malware diffusion (`A.8`), Denial of Service (`A.24`), masquerading of identity (`A.5`), abuse of access privileges (`A.6`), software/log manipulation (`A.3`, `A.22`), logical border intrusion (`A.51`–`A.53`), and targeted social engineering against IT staff (`A.30`).
* **Human Errors & Technical Failures (`[E]`):** Software vulnerabilities (`E.20`), patching/maintenance defects (`E.21`), configuration/monitoring errors (`E.3`, `E.4`), accidental data alteration/leaks (`E.15`, `E.19`), and staff shortage (`E.28`).
* **Privacy & GDPR Compliance Risks (`[PR]`):** Unauthorized reading/modification of personal data (`PR.2n`, `PR.2m`), excessive data retention (`PR.g6`), inadequate DPIA (`PR.g13`), and non-compliant international data transfers (`PR.g7`).
* **Physical & Industrial Hazards (`[N]` / `[I]`):** Fire (`N.1`/`I.1`), water damage (`N.2`/`I.2`), power interruption (`I.6`), and hardware failure (`I.5.2`).

---

## 4. Risk Treatment & ISO/IEC 27002:2022 Safeguard Mapping

To reduce residual risk within TrustBank's risk appetite, safeguards were prioritized based on PILAR's criticality scoring (`1–10`) and mapped directly to **ISO/IEC 27002:2022** control domains:

### 4.1 High-Priority PILAR Safeguards (`Score 7–9 / 10`)
* **`[IA]` Identification and Authentication (`Score: 9` — Elimination):** Multi-Factor Authentication (MFA) and strong identity verification across banking apps and privileged accounts.
* **`[K]` Protecting Cryptographic Keys (`Score: 9` — Elimination):** Lifecycle key management (`SC-12`) to protect customer financial records at rest and in transit.
* **`[COM]` Protection of Communications (`Score: 9` — Prevention):** TLS encryption, secure network segmentation, and encrypted banking channels.
* **`[D]` Protection of Data / Information (`Score: 8` — Prevention):** Data classification, encryption, and strict access boundaries for PII/financial records.
* **`[AC]` Logical Access Control (`Score: 7` — Elimination):** Role-Based Access Control (RBAC) and Principle of Least Privilege.
* **`[IP]` Logical Border Protection System (`Score: 7` — Prevention):** Next-Generation Firewalls (NGFW), IDS/IPS, and DMZ isolation.
* **`[tools]` Security Tools (`Score: 7` — Prevention):** Endpoint Detection & Response (EDR), SIEM monitoring, and anti-malware defenses.

### 4.2 ISO/IEC 27002:2022 Control Domains Applied
1. **Organizational Controls (`Clause 5`):** Information security policies (`5.1`), segregation of duties (`5.3`), threat intelligence (`5.7`), access control (`5.15`), incident management (`5.24`–`5.28`), ICT readiness for business continuity (`5.30`), and PII privacy protection (`5.34`).
2. **People Controls (`Clause 6`):** Background screening (`6.1`), security awareness education and training (`6.3`), remote working security (`6.7`), and security event reporting (`6.8`).
3. **Physical Controls (`Clause 7`):** Physical security perimeters (`7.1`), physical entry controls (`7.2`), physical security monitoring (`7.4`), and clear desk/clear screen policies (`7.7`).
4. **Technological Controls (`Clause 8`):** Privileged access rights (`8.2`), secure authentication (`8.5`), malware protection (`8.7`), technical vulnerability management (`8.8`), data masking (`8.11`), Data Leakage Prevention (`8.12`), logging (`8.15`), monitoring activities (`8.16`), network segregation (`8.22`), and cryptography (`8.24`).

---

## 5. Visual Risk Assessment Artifacts (PILAR)

#### Asset Criticality Valuation Matrix
![PILAR Asset Valuation](./01-pilar-asset-valuation.png)

#### Prioritized Safeguards & Risk Treatment Scoring
![PILAR Safeguards Priority](./02-pilar-safeguards-priority.png)

#### ISO/IEC 27002:2022 Technological Controls Mapping
![ISO 27002 Controls Mapping](./03-iso27002-controls-mapping.png)

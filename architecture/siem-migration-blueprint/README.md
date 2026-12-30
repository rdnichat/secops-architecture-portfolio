# IBM QRadar to Google SecOps Migration Blueprint

**Source:** IBM QRadar (On-Prem / QRoC)  
**Target:** Google SecOps (Chronicle SIEM & SOAR)  
**Approach:** Discovery-first, decoupled ingestion, parallel-run validation, and gated cutover

> **2027 Platform Readiness (Design Guardrails)**
> * **Ingestion:** Use **Bindplane (OTel)** + **Chronicle API** (legacy forwarder is EOL Jan 2027 / stops ingesting Apr 2027; legacy Ingestion & Backstory APIs shut down Jul 2027).
> * **Lookups:** Migrate QRadar Reference Sets/Tables directly into **Data Tables** (`%table.column`), as legacy Reference Lists retire in Jul 2027.
> * **Cloud Feeds & IOCs:** Use the **v2 connector framework (STS)** for cloud storage (v1 retires Mar 2027) and **`GTI_IOC`** for threat feeds (legacy Mandiant/OSINT IOC feeds retire Mar 2027).
> * **SOAR Access:** Align SOAR permission groups directly with **Google Cloud IAM** (Stage 2 deadline Mar 2027).

---

## 1. Architecture at a Glance

```mermaid
flowchart LR
    subgraph L1["1. Sources"]
        S1["Cloud & SaaS<br/>Entra ID, Okta, AWS/Azure/GCP"]
        S2["On-Prem & Network<br/>AD, Firewalls, Linux, WinCollect"]
    end

    subgraph L2["2. Ingestion Layer"]
        F1["Native APIs &<br/>v2 Cloud Feeds"]
        BP["Bindplane (OTel)<br/>Filter & Fan-Out"]
    end

    subgraph L3["3. SIEM Layer"]
        QR["IBM QRadar<br/>(Parallel Run)"]
        UDM["Google SecOps<br/>Parsers & UDM"]
        DET["Curated + YARA-L 2.0<br/>Entity Graph & Data Tables"]
    end

    subgraph L4["4. Response"]
        SOAR["SecOps SOAR<br/>Cases & Playbooks"]
        ITSM["ServiceNow / Jira<br/>(2-Way Sync)"]
    end

    S1 --> F1 --> UDM
    S2 --> BP
    BP -->|"Mirror"| QR
    BP -->|"Chronicle API"| UDM
    UDM --> DET --> SOAR <--> ITSM

    style L1 fill:#f8fafc,stroke:#64748b
    style L2 fill:#eff6ff,stroke:#2563eb
    style L3 fill:#f0fdf4,stroke:#16a34a
    style L4 fill:#fff7ed,stroke:#ea580c
    style QR fill:#fef2f2,stroke:#dc2626,stroke-dasharray: 5 5
```

---

## 2. Five-Phase Execution Plan (Slide-by-Slide View)

### Phase 1: Discovery & Baseline
**Goal:** Know exactly what QRadar is doing today before moving a single log or rule.

* **Inventory & Volume:** Export active log sources, EPS/GB baselines, peak burst rates, and high-volume sources (firewalls, proxies, AD, cloud).
* **QRadar-Specific Audit:** Document custom DSMs, log source extensions, regex custom event properties (CEPs), QID usage, and Network Hierarchy.
* **Parser & Support Check:** Map every log type against Google SecOps supported parsers. Flag missing parsers or legacy protocols early.
* **Rule Export:** Pull all active Offense rules, Building Blocks, AQL searches, and Reference Sets with last-fired dates.
* **Risk Logging:** Move every unsupported tool or gap into the **Risk Register** (Section 6.3) for client disposition.

* **Deliverables:** Tiered Log Source Inventory (Tier 1–3) · Rule Rationalization Sheet · RACI · Wave Plan
* **Exit Gate 1:** Client signs off on Tier 1 scope, Risk Register decisions, and target rule count.

---

### Phase 2: Ingestion & UDM Foundation
**Goal:** Build a decoupled, parallel data pipeline without disrupting live QRadar monitoring.

* **Tenant & IAM Setup:** Provision the Google SecOps tenant, Cloud IAM roles, WIF / Service Accounts, and GCS cold archive bucket.
* **Cloud First:** Turn on native SaaS/Cloud API feeds (Entra ID, Okta, AWS, Azure, GCP) using v2 connectors for fast wins.
* **On-Prem Collectors:** Deploy **Bindplane (OTel)** on temporary IPs to replace WinCollect/Event Collectors over time.
* **Parallel Fan-Out & Filtering:** Mirror streams to both QRadar and Google SecOps. Drop agreed debug/health-check noise; route raw compliance logs to GCS.
* **UDM Validation:** Verify default parsers populate core fields (`principal.ip`, `target.user.userid`, `metadata.event_type`, `security_result.action`). Build parser extensions or custom parsers for Tier 2/3.

* **Deliverables:** Live Tier 1–2 Pipelines · Custom Parsers / Extensions · Ingestion Health Dashboard (GB/day, lag, parse errors)
* **Exit Gate 2:** 24-hour EPS matches baseline within tolerance; zero critical UDM field drops on Tier 1 sources.

---

### Phase 3: Detection & SOAR Engineering
**Goal:** Modernize detections for UDM and automate triage—never lift-and-shift old noise.

* **Curated Detections First:** Enable Google-managed rulesets matching the client's MITRE ATT&CK coverage before writing custom code.
* **YARA-L 2.0 Rewrite:** Translate remaining QRadar rules and unpacked Building Blocks into YARA-L 2.0 (see **Section 3**).
* **Context & Lookups:** Prune stale entries from QRadar Reference Sets and migrate active data into **Data Tables**. Wire Entity Graph context (AD/IdP/CMDB).
* **SOAR & ITSM:** Configure alert grouping into Cases, automated enrichment (GTI/EDR/IAM), approval gates, and **2-way ITSM sync** (ServiceNow/Jira).
* **CI/CD & Unit Tests:** Store custom YARA-L rules in Git and test against replayed or synthetic logs.

* **Deliverables:** Enabled Curated Rulesets · Git YARA-L Repo · Data Tables · Staged SOAR Playbooks
* **Exit Gate 3:** 100% of Wave 1 rules unit-tested; test alerts group into Cases and sync bidirectionally with ITSM.

---

### Phase 4: Pilot, Parallel Run & UAT
**Goal:** Prove parity and analyst readiness before turning off QRadar alerting.

* **Controlled Pilot / POC:** Start with 1–2 representative sources (include one noisy or messy source, not just the cleanest connector).
* **Shadow Run (2–4 Weeks):** Compare QRadar Offenses vs. Google SecOps alerts daily for true-positive/false-positive parity and missing fields.
* **Evidence Retrieval Test:** Have an L1 analyst reconstruct a test case using normal permissions (verify original timestamp, source, and actor).
* **Recovery & Failure Test:** Simulate a collector outage and confirm operators can tell a *quiet source* apart from a *parse failure* or *blocked pipeline*.
* **Tuning:** Adjust YARA-L thresholds, exclusions, and Data Table allow-lists with SOC leads.

* **Deliverables:** Daily Parity Report · UAT Sign-Off Sheet · Outage Recovery Log
* **Exit Gate 4 (Go / No-Go):** SOC Lead signs off on alert parity, UAT results, CAB change ticket, and rollback plan.

---

### Phase 5: Cutover, Hypercare & Decommission
**Goal:** Shift live SOC operations cleanly and exit QRadar licensing on schedule.

* **Static IP Swap:** During the approved CAB window, swap staged Bindplane collectors onto the legacy QRadar collector static IPs (avoids mass firewall edits).
* **SOC Cutover:** Shift L1/L2/L3 triage to Google SecOps SOAR + ITSM.
* **Hypercare (2–4 Weeks):** Run daily 15-minute standups for rapid rule tuning, SLA checks, and blocker resolution.
* **Rule Retirement:** Disable migrated rules in QRadar **only** after SOC Lead sign-off.
* **Archive & Exit:** Move QRadar to read-only mode (or export raw logs to GCS) for compliance retention, then shut down Event Collectors/Processors.

* **Deliverables:** Cutover Report · Read-Only Compliance Archive · Decommission & License-Exit Sign-Off
* **Closeout Gate:** Zero critical hypercare defects; legacy collectors decommissioned on schedule.

---

## 3. Rationalizing 1,000+ QRadar Rules

Do not convert 1,000 rules 1-to-1. Run them through a **4-step funnel**:

1. **Retire (typically 25–40%):** Drop dead rules, duplicates, and rules tied to decommissioned apps.
2. **Map to Curated Detections (typically 30–40%):** Cover standard threats with Google-managed rulesets (zero logic maintenance).
3. **Consolidate:** Merge multiple vendor-specific QRadar rules into one source-agnostic UDM rule.
4. **Translate Custom Gaps (typically 15–25%):** Hand-build or assist-translate only true business-specific logic.

### Translation Options: Pros & Cons

| Option | Pros | Cons | Best For |
| :--- | :--- | :--- | :--- |
| **Curated Detections** | Google-maintained, fast rollout, low overhead | Enabled as rulesets (not individual cherry-picked rules); still needs tuning | Standard threats (brute force, credential dumping, cloud misconfig) |
| **Agentic Migration Helper / SecOps Labs** | Fast batch mapping & YARA-L drafting; generates synthetic test logs | Output is a **draft**, not production-ready; requires architect review | Accelerating 100–1,000+ QRadar rule backlogs |
| **Sigma → YARA-L** | Vendor-neutral standard; easy CI/CD integration | Drops QRadar context (Building Blocks, Reference Sets, Entity Graph) | Generic baseline detections & threat-intel feeds |
| **Manual YARA-L Authoring** | Highest fidelity; full Entity Graph & multi-event joins | Slowest; highest engineering effort per rule | Crown-jewel detections, fraud logic, complex correlations |

---

## 4. QRadar → Google SecOps Construct Mapping

| IBM QRadar | Google SecOps | Architect Watch-Out |
| :--- | :--- | :--- |
| **DSM / Log Source Extension** | Default Parser + Extension / Custom Parser | Document custom regex CEPs early so business fields are not dropped. |
| **QID Taxonomy** | UDM (`metadata.event_type`, `security_result.*`) | No 1:1 mapping; track QID-to-UDM as its own workstream. |
| **Building Blocks & Rules** | Curated Detections + YARA-L 2.0 | Unpack nested Building Blocks before rewriting. |
| **AQL Saved Searches** | UDM Search / YARA-L 2.0 | Replace raw regex strings with normalized UDM fields. |
| **Reference Sets / Tables** | **Data Tables** (`%table.column`) | Migrate straight to Data Tables (Reference Lists retire Jul 2027). |
| **Network Hierarchy** | Entity Graph / Data Tables | Keep CIDR/zone mappings aligned for internal vs. external directionality. |
| **Offenses** | SOAR Cases (Alert Grouping) | Group related alerts to prevent 1-alert-per-ticket storms. |
| **WinCollect / Collectors** | Bindplane (OTel) + Chronicle API | Use static IP swap at cutover to avoid touching every network device. |

---

## 5. Governance, Risk Register & Cutover Controls

### 5.1 Governance Cadence
* **Daily Standup (15 min — Pilot & Cutover):** Blockers, EPS drops, parser defects, open CAB tickets.
* **Weekly Technical Sync:** Onboarding status, UDM mapping fixes, shadow-run parity.
* **Bi-Weekly Steering Committee:** Scope/budget escalations, risk sign-offs, wave Go/No-Go dates.
* **CAB (Change Control):** Required for every collector swap, firewall change, and legacy rule shutdown.

### 5.2 RACI Matrix
| Activity | Architect / PM | Client SOC Lead | SecOps Eng | Infra / Network | Compliance |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Discovery & Scope Sign-Off | **A** | **C** | **R** | **C** | **I** |
| Bindplane / API / Firewall Setup | **I** | **I** | **C** | **R / A** | **I** |
| Parser & UDM Validation | **A** | **C** | **R** | **I** | **I** |
| Rule Rationalization & Retirement | **C** | **A** | **R** | **I** | **C** |
| UAT & Parity Sign-Off | **A** | **R** | **C** | **I** | **C** |
| Go / No-Go & Decommission | **R** | **A** | **C** | **C** | **A** |

*(**R** = Responsible · **A** = Accountable · **C** = Consulted · **I** = Informed)*

### 5.3 Risk Register (Unsupported Sources & Migration Gaps)
Log every gap formally and get written client sign-off—never quietly skip a source.

| Risk / Gap | Impact | Mitigation / Disposition | Owner |
| :--- | :--- | :--- | :--- |
| **No default parser available** | Raw/unparsed logs; YARA-L rules won't match UDM | Build custom parser, request prebuilt parser from Google, or normalize in Bindplane | SecOps Eng + SOC Lead |
| **Unsupported legacy protocol** *(e.g., SMB Tail, DB poll)* | Cannot pull directly via Chronicle API or Syslog | Convert to Syslog/JSON via Bindplane script, stage to GCS, or archive for compliance only | Infra + Compliance |
| **Undocumented QRadar CEPs** | Fraud or audit fields silently dropped | Audit regex CEPs in Phase 1; build parser extensions before Wave cutover | SecOps Eng |
| **Wrong timestamp mapping** | Events fall outside retention window (invisible in search) | Validate timestamps in parser preview before promoting to prod | SecOps Eng |
| **Legacy / low-value tool** | Delays Wave 1 with high effort and low risk reduction | Formally **Accept Risk / Retire** and exclude from active detection | SOC Lead / CISO |

### 5.4 Rollback Triggers
Trigger the CAB rollback plan immediately if any of these occur:
* **Ingestion:** >20% EPS drop below baseline lasting >30 minutes.
* **Detection:** Any Tier 1 rule fails simulated smoke testing post-cutover.
* **ITSM Sync:** 2-way integration fails to create or update High/Critical tickets.
* **Parsing:** Parse-error spike drops mandatory UDM fields on Tier 1 sources.

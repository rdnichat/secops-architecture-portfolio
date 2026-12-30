# Enterprise Multi-SIEM to Google SecOps Migration Blueprint

**Migration Order:** IBM QRadar → FortiSIEM → Splunk  
**Target Platform:** Google SecOps (Chronicle SIEM & SOAR)  
**Delivery Model:** Governance-led, discovery-first, parallel-run, and wave-based cutover

---

## 1. End-to-End Architecture & Governance Flow

```mermaid
flowchart TB
    subgraph GOV["Governance & Program Control (Runs Across Every Phase)"]
        direction LR
        G1["Steering Committee<br/>& Weekly Cadence"] --- G2["RACI & Stakeholder<br/>Ownership"] --- G3["CAB / Change Control<br/>& Risk Register"] --- G4["Stage-Gate Sign-Offs<br/>& Go / No-Go"]
    end

    subgraph FLOW["Migration Execution Lifecycle"]
        direction LR
        P1["1. Discovery<br/>& Audit"] --> P2["2. Ingestion<br/>& Parsers"] --> P3["3. Rules &<br/>SOAR Build"] --> P4["4. Parallel Run<br/>& UAT"] --> P5["5. Cutover &<br/>Decommission"]
    end

    GOV -. "Approves & Tracks" .-> FLOW

    style GOV fill:#f3f4f6,stroke:#4b5563,stroke-width:2px,stroke-dasharray: 5 5
    style FLOW fill:#eef4ff,stroke:#3b82f6,stroke-width:2px
```

### Technical Data Flow (Clean View)

```mermaid
flowchart LR
    A["Log Sources<br/>Cloud, SaaS, On-Prem"] --> B["Bindplane (OTel) /<br/>Native Cloud APIs"]
    B -->|"Parallel Copy"| C["Legacy SIEM<br/>QRadar / FortiSIEM / Splunk"]
    B -->|"HTTPS API / WIF"| D["Google SecOps SIEM<br/>Parsers, UDM & YARA-L"]
    D --> E["Google SecOps SOAR<br/>Playbooks & Enrichment"]
    E <-->|"2-Way Sync"| F["ITSM / ITOM<br/>ServiceNow / Jira"]

    style A fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style B fill:#fef08a,stroke:#eab308,color:#1f2937
    style C fill:#f3f4f6,stroke:#6b7280,color:#1f2937
    style D fill:#dbeafe,stroke:#2563eb,color:#1e3a8a
    style E fill:#ffedd5,stroke:#ea580c,color:#7c2d12
    style F fill:#e0e7ff,stroke:#4f46e5,color:#312e81
```

---

## 2. Governance, RACI & Program Controls

A SIEM migration fails without clear ownership and sign-off gates. Establish these controls before touching a single collector or rule:

### Governance Cadence
* **Daily Standup (15 min during Pilot & Cutover):** Track blocker tickets, parser delays, EPS spikes, and open change requests.
* **Weekly Technical Working Group:** Review log source onboarding progress, UDM parsing defects, and YARA-L rule parity.
* **Bi-Weekly Steering Committee:** Escalate budget/scope changes, compliance risks, and approve wave Go/No-Go dates.
* **Change Advisory Board (CAB):** Every collector swap, static IP cutover, firewall rule update, and legacy rule shutdown requires an approved change ticket with a tested rollback plan.

### RACI Matrix
| Activity | Program Manager / Architect | Client SOC Lead | SecOps Engineering | Infra / Cloud / Network | Compliance / Risk |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Discovery & Scope Sign-Off | **A** | **C** | **R** | **C** | **I** |
| Firewall / API / Bindplane Deployment | **I** | **I** | **C** | **R / A** | **I** |
| Parser Validation & UDM Mapping | **A** | **C** | **R** | **I** | **I** |
| Legacy Rule Rationalization & Retirement | **C** | **A** | **R** | **I** | **C** |
| UAT & Parallel-Run Parity Sign-Off | **A** | **R** | **C** | **I** | **C** |
| Cutover Go / No-Go & Decommission | **R** | **A** | **C** | **C** | **A** |

*Legend: **R** = Responsible, **A** = Accountable, **C** = Consulted, **I** = Informed.*

---

## 3. Detailed 5-Phase Migration Execution Plan

### Phase 1: Discovery, Baseline & Planning
1. Export full log source inventory, current EPS / daily GB volume, and peak burst ratios from the legacy SIEM.
2. Separate **high-volume log sources** (firewalls, proxies, AD, cloud audit) from low-volume/legacy apps.
3. Check every log type against Google SecOps supported log types and note whether a **default parser** exists.
4. Flag **unsupported or custom internal apps** and decide with the client: build a custom parser, route via Bindplane/OTel, send to cold storage for compliance, or retire.
5. Export all active correlation rules, building blocks, reference sets, and saved searches; mark each as **Migrate**, **Consolidate**, or **Retire**.
6. Define compliance retention needs, legal hold rules, and baseline SOC metrics (MTTD, MTTR, false-positive rate).
7. **Stage-Gate 1 Sign-Off:** Client approves the Log Source Inventory, Rule Rationalization Sheet, Wave Plan, and RACI.

### Phase 2: Ingestion Foundation, Bindplane & Parser Validation
1. Provision the Google SecOps tenant, IAM roles, Workload Identity Federation (WIF) / Service Accounts, and GCS raw archive bucket.
2. Configure **native cloud/SaaS API feeds** first (GCP Audit, AWS CloudTrail via S3+SQS, Azure Event Hubs, Entra ID, Okta, M365).
3. Deploy **Bindplane (OpenTelemetry)** collectors for on-prem Windows (AD/DNS/IIS), Linux, firewalls, and Syslog sources.
4. Apply pre-ingestion filtering in Bindplane to drop agreed debug/health-check noise (~20–22% typical reduction) while archiving raw logs if required for audit.
5. Verify logs land cleanly in Google SecOps and confirm default parsers populate key UDM fields (`principal.ip`, `target.user.userid`, `metadata.event_type`, `security_result.action`).
6. Build and unit-test parser extensions or custom parsers for Tier 2/3 sources.
7. **Stage-Gate 2 Sign-Off:** Ingestion health green, EPS matches baseline within agreed variance, and UDM field checklist passed.

### Phase 3: Rule Translation, SOAR Playbooks & ITSM Integration
1. Rewrite prioritized legacy rules into **YARA-L 2.0** using UDM fields (consolidating duplicate vendor-specific rules where possible).
2. Migrate reference lists, allow-lists, and Entity Graph context feeds (AD/Entra ID/Okta user and CMDB asset data).
3. Build or adapt **Google SecOps SOAR** playbooks: alert grouping → automated enrichment (GTI/EDR/IAM) → approval gate → containment.
4. Configure **bidirectional ITSM/ITOM sync** (ServiceNow, Jira, BMC Remedy, or OpsRamp) so ticket creation, priority, notes, and closure stay synchronized both ways.
5. **Stage-Gate 3 Sign-Off:** Unit tests pass for all Wave 1 rules, playbooks trigger cleanly in staging, and test tickets sync both ways with ITSM.

### Phase 4: Pilot / POC, Parallel Run & UAT
1. Select **1–2 representative log sources or client environments** for the initial Pilot / POC before moving the whole fleet.
2. Run Google SecOps **in parallel** with the legacy SIEM (shadow mode) for 2–4 weeks.
3. Compare alert volume, true-positive/false-positive ratios, and missing fields between the legacy SIEM and Google SecOps daily.
4. Tune YARA-L thresholds, exclusions, and Entity Graph joins with L1/L2/L3 SOC analysts.
5. Run formal **UAT scenarios** (simulated brute force, phishing, firewall blocks, and end-to-end ITSM ticket closure).
6. **Stage-Gate 4 (Go / No-Go Gate):** Formal approval from SOC Lead, Architect, and Compliance covering EPS parity, 24-hour alert parity, UAT sign-off, and rollback readiness.

### Phase 5: Cutover, Hypercare & Legacy Decommission
1. Execute approved CAB change window to cut SOC triage over to Google SecOps SOAR + ITSM.
2. Complete any static IP collector swaps for on-prem network devices to avoid mass firewall edits.
3. Run **2–4 weeks of Hypercare** with daily check-ins, rapid rule tuning, and SLA monitoring.
4. Disable migrated rules on the legacy SIEM only after SOC Lead sign-off.
5. Keep the legacy SIEM in **read-only / archive mode** (or export raw buckets to GCS/S3) for compliance lookbacks.
6. Shut down legacy collectors, workers, and licenses; close out the migration with a final handover pack and QBR baseline.

---

## 4. Platform-Specific Migration Steps (Detailed)

### 4.1 IBM QRadar → Google SecOps
1. **Inventory & Baseline:** Export QRadar Log Sources, active DSMs, custom event properties (CEPs), EPS per domain/tenant, and license limits.
2. **Collector Staging & Static IP Swap:** Build Bindplane/OTel collectors on temporary IPs, mirror syslog/WinCollect streams to verify parsing, then swap to the legacy QRadar collector's static IP during the CAB window so network devices don't need reconfiguration.
3. **Rule & Building Block Mapping:** Export all Offense rules, Building Blocks, and AQL saved searches. Break down nested Building Blocks so dependencies are mapped cleanly before rewriting them into declarative **YARA-L 2.0** rules.
4. **Reference Sets & Offenses:** Export QRadar Reference Sets/Tables and convert them into Google SecOps Reference Lists; map Offense types and severity weights to SOAR Case priority rules.
5. **Parallel Run & Validation:** Compare QRadar Offenses vs. Google SecOps YARA-L detections over the 2–4 week shadow period; confirm custom event properties map properly to UDM.
6. **Read-Only Archive & Decommission:** Drop QRadar ingestion to zero after cutover sign-off, retain QRadar in read-only mode (or archive raw logs to GCS) for compliance retention, and shut down Event Collectors/Processors.

### 4.2 FortiSIEM → Google SecOps
1. **Architecture & CMDB Audit:** Inventory virtual Collectors, Worker servers, Supervisor nodes, and CMDB organizations/device lists. Clean up stale or decommissioned devices first so you don't migrate dead assets.
2. **Agent & Custom Parser Check:** Audit WinCollect/expanded agents (IIS, DNS, Exchange) and list every proprietary or niche device using custom FortiSIEM parsers.
3. **Collector Cutover & Ingestion:** Deploy Bindplane/OTel collectors alongside FortiSIEM collectors, route high-volume and Windows telemetry in parallel, and build custom Google SecOps parsers/extensions for proprietary formats.
4. **Rule & Incident Mapping:** Translate FortiSIEM correlation rules and incident categories into **YARA-L 2.0** rules and Google SecOps Curated Detections.
5. **Phased SOAR Bridge:** Use the **FortiSIEM Incidents Connector** in Google SecOps SOAR during transition so analysts work from one unified queue while waves are still migrating.
6. **Decommission & Licensing Exit:** Shut down Worker and Collector servers once parity is signed off, remove active CMDB monitoring objects (keeping the org shell only if needed for historical lookups), and close out device/EPS licensing.

### 4.3 Splunk (Enterprise / ES / Phantom) → Google SecOps
1. **Index, App & CIM Audit:** Inventory Splunk indexes, sourcetypes, Heavy Forwarders, Universal Forwarders, Splunk ES Correlation Searches, and Phantom playbooks. Check ingestion volume (GB/day) per sourcetype.
2. **Parallel Forwarding Setup:** Update Heavy Forwarder `outputs.conf` (and verify Splunk CIM Add-on normalization) to send a parallel copy of syslog/raw events to Bindplane without disrupting existing Splunk indexing.
3. **Transitional SOAR Integration:** Upgrade/configure the `TA-Siemplify` add-on if pulling Splunk ES Notable Events into Google SecOps SOAR during phased waves.
4. **SPL → YARA-L 2.0 Translation:** Export correlation searches, lookup tables, and macros. Translate SPL into **YARA-L 2.0** (`events`, `match`, `outcome`, `condition`)—using the SPL-to-YARA-L translator as a starting draft, then manually optimizing for UDM and Entity Graph.
5. **Phantom Playbook Rebuild:** Map each Phantom playbook's inputs, enrichment actions, and containment steps into modular Google SecOps SOAR playbooks wired to your ITSM.
6. **Archive & Decommission:** Export historical Splunk frozen/cold buckets to GCS/S3 for compliance retention, disable retired correlation searches, and decommission Heavy Forwarders, Indexers, and Search Heads.

---

## 5. Rollback Criteria & Cutover Checklist
Trigger the CAB rollback plan immediately if any of these happen during cutover:
* Sustained ingestion drop (>20% below baseline EPS) lasting more than 30 minutes with no active fix.
* Critical Tier 1 detection rule failing to fire on simulated test events during smoke testing.
* Bidirectional ITSM sync failing to create or update High/Critical incidents for SOC analysts.
* Unresolved parser failure dropping mandatory fields (`principal.ip`, `target.user.userid`, `metadata.event_type`) on Tier 1 sources.

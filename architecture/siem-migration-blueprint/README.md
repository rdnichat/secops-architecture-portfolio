# IBM QRadar to Google SecOps Migration Blueprint

**Source Platform:** IBM QRadar (On-Prem / QRoC)  
**Target Platform:** Google SecOps (Chronicle SIEM & SOAR)  
**Delivery Standard:** Discovery-led, Governance-gated, Parallel-run Cutover  
**Lifecycle Context:** Legacy Chronicle Forwarder reaches EOL on **January 1, 2027** (stops ingesting **April 1, 2027**), and the legacy Ingestion API shuts down on **July 20, 2027** — **Bindplane (OpenTelemetry)** + **Chronicle API** is the standard target path.

---

## 1. End-to-End QRadar → Google SecOps Architecture

```mermaid
flowchart LR
    subgraph SRC["1. Telemetry & Collection"]
        direction TB
        S1["Cloud & SaaS<br/>Entra ID, Okta, AWS, Azure, GCP"]
        S2["On-Prem & Network<br/>AD, Firewalls, Linux, WinCollect"]
    end

    subgraph ING["2. Decoupled Ingestion Layer"]
        direction TB
        API["Native Cloud / SaaS Feeds"]
        BP["Bindplane (OTel Collector)<br/>Filter Noise + Parallel Fan-Out"]
    end

    subgraph LEG["3. Legacy QRadar (Parallel Run)"]
        QR["DSMs / QID / AQL<br/>Offenses & Building Blocks"]
    end

    subgraph SEC["4. Google SecOps SIEM"]
        direction TB
        UDM["Default & Custom Parsers<br/>(UDM Normalization)"]
        DET["Curated Detections +<br/>YARA-L 2.0 + Entity Graph"]
    end

    subgraph RESP["5. SOAR & ITSM"]
        SOAR["SOAR Case Grouping<br/>& Automated Playbooks"]
        ITSM["ServiceNow / Jira<br/>(2-Way Sync)"]
    end

    S1 --> API --> UDM
    S2 --> BP
    BP -->|"Static Mirror"| QR
    BP -->|"Chronicle API / WIF"| UDM
    UDM --> DET --> SOAR <--> ITSM

    style SRC fill:#f8fafc,stroke:#64748b,stroke-width:1.5px
    style ING fill:#eff6ff,stroke:#2563eb,stroke-width:1.5px
    style LEG fill:#fef2f2,stroke:#dc2626,stroke-width:1.5px,stroke-dasharray: 5 5
    style SEC fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style RESP fill:#fff7ed,stroke:#ea580c,stroke-width:1.5px
```

---

## 2. The 5-Phase Migration Matrix (Deliverables & Exit Gates)

| Phase | Core Engineering & Discovery Work | Key Deliverables | Hard Exit Criteria (Gate) |
| :--- | :--- | :--- | :--- |
| **1. Discovery, Baseline & Risk Register** | • Export QRadar Log Sources, EPS/GB baselines, custom DSMs, CEPs (regex), QIDs, Building Blocks, Reference Sets, and Network Hierarchy<br>• Check every log source against Google SecOps supported log types & default parsers<br>• Log every unsupported source, missing parser, or legacy protocol into the **Risk Register** | • Tiered Log Source Inventory (Tier 1–3)<br>• Risk Register with client-approved disposition<br>• Rule Rationalization Sheet<br>• RACI & Wave Plan | **Gate 1:** Client signs off on Tier 1 scope, Risk Register acceptances, and target rule count |
| **2. Ingestion & UDM Foundation** | • Provision Google SecOps tenant, IAM, WIF / Service Accounts, and GCS cold archive<br>• Deploy **Bindplane (OTel)** for on-prem/Syslog + native API feeds for Cloud/SaaS<br>• Set up parallel fan-out so QRadar stays untouched; drop agreed debug noise | • Live Tier 1–2 pipelines<br>• Parser extensions / custom parsers for Tier 3<br>• Ingestion health baseline (GB/day, lag, parse errors) | **Gate 2:** 24h EPS matches baseline tolerance; mandatory UDM fields verified (`principal.ip`, `target.user.userid`, `security_result.action`) |
| **3. Detection Rationalization & SOAR Build** | • Rationalize 1,000+ QRadar rules using the funnel in **Section 4**<br>• Enable **Curated Detections** first; translate remaining logic into **YARA-L 2.0**<br>• Convert Reference Sets → Reference Lists; wire Entity Graph & Network Hierarchy<br>• Build SOAR playbooks + 2-way ITSM sync | • Curated rulesets enabled + Git CI/CD YARA-L repo<br>• Unit-test suite (replayed / synthetic logs)<br>• Staged SOAR playbooks & ITSM connector | **Gate 3:** 100% of Wave 1 rules unit-tested; test alerts group into Cases and sync bidirectionally with ITSM |
| **4. Pilot / POC & Shadow Run (UAT)** | • Onboard 1–2 representative sources first as a controlled Pilot / POC<br>• Run QRadar Offenses vs. Google SecOps alerts side by side (2–4 weeks)<br>• Run evidence-retrieval drills and simulated collector outage/recovery tests | • Daily parity report (TP/FP ratio, missing fields)<br>• Recovery test log<br>• Tuned thresholds & allow-lists | **Gate 4 (Go / No-Go):** SOC Lead signs off on alert parity, UAT results, CAB change, and rollback plan |
| **5. Cutover, Hypercare & Decommission** | • Stage collectors on temp IPs, then swap to QRadar collector static IPs (avoids mass firewall edits)<br>• Shift L1/L2/L3 triage to Google SecOps SOAR<br>• Run 2–4 week hypercare; disable migrated QRadar rules<br>• Move QRadar to read-only archive or export raw logs to GCS | • Production cutover report<br>• Read-only compliance archive<br>• Decommission & license-exit sign-off | **Closeout:** Zero critical hypercare defects; QRadar Event Collectors/Processors decommissioned |

---

## 3. Risk Register: Unsupported Log Sources & Missing Parsers

When QRadar collects from legacy appliances or proprietary apps that Google SecOps does not natively support, handle it explicitly through the **Risk Register** with client sign-off—never quietly skip a source:

| Risk / Gap Scenario | Impact | Mitigation Options | Owner / Sign-Off |
| :--- | :--- | :--- | :--- |
| **Log type supported, but NO default parser** | Logs ingest as raw/unparsed; YARA-L rules cannot match UDM fields | 1. Build a **Custom Parser** in SecOps (`Settings > Data Management > Parsers`)<br>2. Request a prebuilt parser from Google<br>3. Normalize upstream in Bindplane/OTel before ingest | SecOps Engineering + Client SOC Lead |
| **Unsupported legacy protocol (e.g., SMB Tail, custom DB poll)** | Direct Chronicle API or Syslog cannot pull the source | 1. Convert to Syslog/JSON via Bindplane agent/script<br>2. Stage files via a lightweight intermediary to GCS/S3<br>3. Retain in cold archive only if compliance-only | Infra Team + Compliance |
| **Custom QRadar DSM / heavy regex CEPs** | Fraud or audit fields may be missed during default UDM parsing | Audit every CEP regex upfront; add a **Parser Extension** or custom parser to map the exact fields into UDM | SecOps Engineering |
| **Incorrect timestamp mapping in custom parser** | Data is ingested but falls outside retention window (invisible in search) | Validate event timestamps in parser preview (`statedump` plugin) before promotion; allow 15–30 min propagation | SecOps Engineering |
| **Decommissioned / low-value legacy tool** | Wastes engineering hours and delays Wave 1 cutover | Formally **Accept Risk / Retire** in the Risk Register and exclude from active detection scope | Client SOC Lead / CISO |

---

## 4. Rationalizing 1,000+ QRadar Rules (Never Lift-and-Shift 1:1)

Converting 1,000 QRadar rules straight into YARA-L wastes months and imports old noise. Run every rule through this **4-stage funnel**:

1. **Audit & Retire (typically removes 25–40%):** Export all rules with last-fired timestamps. Retire dead rules, duplicates, and rules tied to decommissioned apps.
2. **Map to Google SecOps Curated Detections First (typically covers 30–40%):** Before writing custom code, map remaining MITRE ATT&CK techniques to **Google-managed Curated Detections** (rulesets maintained by Google, zero ongoing logic overhead).
3. **Consolidate Vendor-Specific Rules:** Collapse multiple QRadar rules that detect the same behavior across different log sources into a **single source-agnostic YARA-L 2.0 rule** (using UDM fields + Entity Graph).
4. **Translate Remaining Custom Gaps (typically 15–25%):** Only the true business-specific rules get custom YARA-L 2.0 authoring, synthetic log unit tests, and Git CI/CD tracking.

### Rule Translation Options: Pros & Cons

| Approach | How It Works | Pros | Cons | Best Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **Curated Detections (Enable First)** | Enable Google-managed rulesets via Content Hub / threat mapping | • Zero maintenance overhead<br>• Continuously updated by Google<br>• Fast time-to-value | • Enabled as rulesets (not individual cherry-picked rules)<br>• Still requires environment tuning/exclusions | Standard threats (brute force, credential dumping, cloud misconfig, malware) |
| **Sigma → YARA-L Conversion** | Convert open-source/custom Sigma YAML rules into YARA-L 2.0 | • Vendor-neutral standard<br>• Great for rapid baseline coverage & CI/CD pipelines | • Loses QRadar-specific context (Building Blocks, Reference Sets, Entity Graph joins)<br>• Needs manual UDM field tuning | Standardizing generic detections or jumping straight from threat intel feeds |
| **SecOps Labs / AI Migration Helper** | Use Google SecOps Labs Rule Translator or Agentic Migration Helper CLI to draft YARA-L from QRadar logic & map Curated Detections | • Massive speed boost on large rule backlogs<br>• Generates rule annotations & synthetic test log drafts | • Output is a **draft**, not production-ready<br>• Requires senior architect review & false-positive tuning | Triaging and accelerating 100–1,000+ legacy QRadar rules |
| **Manual Architect Authoring** | Hand-write declarative YARA-L 2.0 (`events`, `match`, `outcome`, `condition`) | • Highest fidelity<br>• Full use of Entity Graph, temporal joins, and risk scoring | • Slowest approach; high engineering effort per rule | Tier 1 crown-jewel detections, fraud logic, and complex multi-event correlations |

---

## 5. QRadar → Google SecOps Construct Mapping

| Legacy QRadar Construct | Google SecOps Equivalent | Key Migration Watch-Out |
| :--- | :--- | :--- |
| **DSM / Log Source Extension** | Default Parser + Parser Extension / Custom Parser | Document custom regex CEPs before cutover so business fields aren't silently dropped. |
| **QID Taxonomy** | UDM (`metadata.event_type`, `security_result.*`) | No 1:1 equivalent — track QID-to-UDM mapping as its own workstream. |
| **Building Blocks & Rules** | Curated Detections + YARA-L 2.0 | Unpack nested Building Blocks before translating; don't rebuild what Curated Detections already cover. |
| **AQL Saved Searches** | UDM Search / YARA-L 2.0 | Replace raw string searches with normalized UDM fields for speed and portability. |
| **Reference Sets / Tables** | Reference Lists | Prune stale IPs and expired user entries before migrating. |
| **Network Hierarchy** | Entity Graph / Asset Context / Data Tables | Keep CIDR/zone mappings aligned to client subnets for internal vs. external directionality. |
| **Offenses** | SOAR Cases (Alert Grouping) | Group related YARA-L alerts in SOAR to prevent 1-alert-per-ticket storms. |
| **WinCollect / Event Collectors** | Bindplane (OTel) + Chronicle API | Stage on temp IPs, mirror traffic to verify parsing, then swap to the legacy static IP at cutover. |

---

## 6. Common Migration Challenges & Mitigations

* **Silent Unparsed Data:** Always distinguish between a *quiet source*, a *parse failure*, and a *blocked pipeline* in monitoring—assign an owner to each failure mode before go-live.
* **Alert Fatigue on Day 1:** Never turn on 100% of Curated Detections in alerting mode at once. Run in shadow mode first, tune exclusions, and promote by wave.
* **Evidence Retrieval Gaps:** Passing a detection test is not enough—verify an L1 analyst can actually search, pull raw logs, and reconstruct a case with their normal permissions.

## 7. Cutover Rollback Triggers
Trigger the CAB rollback plan immediately if any of these occur:
* Sustained ingestion drop (**>20% below baseline EPS**) lasting **>30 minutes**.
* Any Tier 1 detection rule fails simulated smoke testing post-cutover.
* Bidirectional ITSM sync fails to create or update High/Critical tickets.
* Parser errors drop mandatory UDM fields (`principal.ip`, `target.user.userid`, `metadata.event_type`) on Tier 1 sources.

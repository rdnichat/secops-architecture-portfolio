# Use Case 02: Legacy SIEM to Google SecOps Migration Blueprint (QRadar / Splunk)

**Scope:** Enterprise Multi-Source SIEM Migration & Detection Modernization  
**Platform:** Google SecOps (Chronicle SIEM & SOAR)  
**Primary Goal:** Move off legacy EPS/storage-heavy SIEMs without carrying over noisy rules or blind spots.

---

## 1. Objective
When migrating from a legacy SIEM like QRadar or Splunk to Google SecOps, lifting and shifting every old log source and correlation rule usually brings old noise and extra cost along for the ride. This blueprint lays out the practical, phased approach I use to audit existing logs, split ingestion properly between **direct cloud APIs** and **BindPlane / Forwarders**, normalize everything into **UDM**, and rewrite detections into clean **YARA-L 2.0** rules wired into **SOAR** playbooks.

---

## 2. Migration, Ingestion & SecOps Flow

```mermaid
flowchart LR
    A(["Legacy SIEM<br/>QRadar / Splunk<br/>(Existing Rules & Logs)"])

    subgraph SIEM_LAYER ["1. Ingestion & Google SecOps SIEM (Normalization & Detection)"]
        direction LR
        B1["SaaS & Cloud Logs<br/>Entra ID, Okta, M365, AWS"] --> C1["Direct Feed /<br/>Third-Party API"]
        B2["On-Prem & Network<br/>AD, Firewalls, Linux, VPN"] --> C2["BindPlane /<br/>SecOps Forwarder<br/>(Filter Noise First)"]
        C1 --> D["Default / Custom Parser &<br/>UDM Normalization"]
        C2 --> D
        D --> E["Entity Graph +<br/>YARA-L 2.0 Rules<br/>(Parallel Run & Tuning)"]
    end

    A -- "Audit & Decommission<br/>In Phases" --> B1
    A -- "Audit & Decommission<br/>In Phases" --> B2

    E -. "Validated Alert<br/>(Parity Sign-Off)" .-> T

    subgraph SOAR_LAYER ["2. Google SecOps SOAR Playbook (Automated + Manual Branches)"]
        direction LR
        T["Trigger:<br/>Migrated Alert Case"] --> F["Enrich Entity &<br/>Asset Context (Auto)"]
        F --> G["Cross-Check Legacy vs.<br/>SecOps Alert Volume (Auto)"]
        G --> H["Notify SOC Lead /<br/>Create Audit Ticket (Auto)"]
        H --> I{"Validation Gate<br/>(Cutover Decision)"}

        I -- "1. Parity Confirmed" --> J1["Promote Rule to Prod &<br/>Disable Legacy Rule (Manual)"]
        I -- "2. High Noise / FP" --> J2["Tune YARA-L Threshold &<br/>Keep in Shadow Mode (Manual)"]
        I -- "3. Missing Fields" --> J3["Update Parser Mapping &<br/>Re-test UDM Output (Manual)"]
    end

    %% Legacy Source Style
    style A fill:#fee2e2,stroke:#ef4444,stroke-width:2px,color:#7f1d1d

    %% Section Styles (Distinct SIEM vs SOAR colors)
    style SIEM_LAYER fill:#eef4ff,stroke:#3b82f6,stroke-width:2px,stroke-dasharray: 5 5
    style SOAR_LAYER fill:#fff7ed,stroke:#f59e0b,stroke-width:2px,stroke-dasharray: 5 5

    %% Google SecOps SOAR Node Colors (Matching Playbook UI)
    style T fill:#fef08a,stroke:#eab308,color:#1f2937
    style F fill:#93c5fd,stroke:#3b82f6,color:#1e3a8a
    style G fill:#93c5fd,stroke:#3b82f6,color:#1e3a8a
    style H fill:#93c5fd,stroke:#3b82f6,color:#1e3a8a
    style I fill:#c4b5fd,stroke:#8b5cf6,color:#2e1065
    style J1 fill:#bfdbfe,stroke:#2563eb,color:#1e3a8a
    style J2 fill:#bfdbfe,stroke:#2563eb,color:#1e3a8a
    style J3 fill:#bfdbfe,stroke:#2563eb,color:#1e3a8a
```

---

## 3. Supported Log Sources & Ingestion Mapping

Before touching rules, every log source is sorted by where it lives so we use the right ingestion path from day one:

| Log Source Category | Examples | Google SecOps Ingestion Method | Pre-Ingestion Action |
| :--- | :--- | :--- | :--- |
| **Cloud / SaaS Identity** | Microsoft Entra ID, Okta, Google Workspace | **Third-Party API / Direct Native Feed** | Enable required audit & sign-in scopes only |
| **Cloud Infrastructure** | AWS CloudTrail, Azure Activity, GCP Audit | **Native Cloud Feed / API** | Pull security/control-plane logs; review noisy data events |
| **On-Prem Active Directory** | Domain Controller Security Logs (`4624`, `4625`, `4698`, etc.) | **BindPlane / Google SecOps Forwarder** | Filter low-value system chatter before sending |
| **Network & Perimeter** | Palo Alto, Fortinet, Cisco, Proxy, VPN | **BindPlane / Forwarder (Syslog)** | Drop redundant health checks / allow-list noise if agreed |
| **Servers & Endpoints** | Linux (`auth.log` / `auditd`), EDR telemetry | **Direct API (EDR) / BindPlane (Linux)** | Confirm hostname and user fields map cleanly to UDM |

---

## 4. Phased Migration Approach (How I Run Cutovers)

### Phase 1: Discovery & Log Audit
* Pull the active rule list and top log sources from QRadar or Splunk.
* Tag every rule as **Keep & Rewrite**, **Consolidate**, or **Retire** (typically 20–30% of legacy rules are dead, duplicated, or tied to decommissioned apps).
* Confirm which sources have **out-of-the-box Google SecOps parsers** and flag any custom internal apps early.

### Phase 2: Dual Ingestion & UDM Validation
* Stand up **Direct API Feeds** for SaaS/Cloud sources first (fastest win).
* Deploy **BindPlane / SecOps Forwarders** for on-prem Syslog and Windows Event Logs, keeping a simple filtering strategy so junk events do not bloat ingestion.
* Run sample UDM searches for every onboarded source to confirm key fields (`principal.ip`, `target.user.userid`, `security_result.action`) populate properly.

### Phase 3: Rule Translation & Parallel Run (Shadow Mode)
* Rewrite priority rules into **YARA-L 2.0** using UDM fields instead of raw regex or vendor event IDs wherever possible.
* Run Google SecOps alerts **in parallel** with the legacy SIEM for 2–4 weeks.
* Compare alert counts, true-positive quality, and analyst triage time before signing off.

### Phase 4: SOAR Integration & Legacy Decommission
* Attach automated enrichment playbooks to each promoted rule so analysts get context immediately.
* Only disable a legacy rule **after** the SOC lead signs off on parity.
* Keep the legacy SIEM in read-only mode briefly for compliance/historical audits, then decommission.

### Architectural Notes
* **Do not do a 1:1 rule lift-and-shift:** A single well-written YARA-L 2.0 rule using UDM and Entity Graph often replaces three or four separate vendor-specific rules from QRadar/Splunk.
* **Fix parsers before tuning rules:** If a rule keeps missing events during shadow mode, check UDM parsing first—never hack a rule around a broken parser.
* **Separate ingestion paths:** Never route SaaS APIs through on-prem forwarders just out of habit. Keep SaaS on direct native feeds and save BindPlane/Forwarders for on-prem and Syslog sources.

---

## 5. Google SecOps SOAR Validation Playbook (4 Blocks)

During the parallel run, migrated alerts trigger a lightweight validation flow in SOAR:

### Block A: Enrich Entity & Asset Context
* **Action:** Pull user, IP, and host context from the **Entity Graph** / CMDB / Threat Intel.
* **Goal:** Confirm migrated UDM fields map cleanly to SOAR entities so downstream actions don't fail on empty identifiers.

### Block B: Legacy vs. SecOps Parity Check
* **Action:** Query ticket/alert volume tags for the same rule ID and time window.
* **Goal:** Flag rules that either fire far too often (missing exclusion/allow-list) or stay completely silent (parser or field mismatch).

### Block C: SOC Lead Notification & Audit Ticket
* **Integration:** `Jira / ServiceNow` + `Teams / Slack`
* **Action:** Log a structured cutover ticket with sample UDM events, enrichment output, and rule version for audit trail.

### Block D: Cutover Validation Gate (3 Branches)
* **`1. Parity Confirmed`:** Promote the YARA-L rule to production and schedule the matching legacy rule for shutdown.
* **`2. High Noise / FP`:** Keep the rule in shadow mode, refine the threshold or Entity Graph condition, and re-test.
* **`3. Missing Fields`:** Route back to parser engineering to fix the UDM field mapping before re-running validation.

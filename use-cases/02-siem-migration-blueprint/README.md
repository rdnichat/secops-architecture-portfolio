# Use Case 02: Legacy SIEM to Google SecOps Migration Blueprint (QRadar / Splunk)

**Scope:** Enterprise SIEM Discovery, Rationalization & Phased Migration  
**Platform:** Google SecOps (Chronicle SIEM & SOAR)  
**Primary Goal:** Run a structured discovery, categorize log sources and parsers, rationalize legacy rules (e.g., 1,000+ QRadar rules), validate via a controlled pilot/POC, and migrate in phases without losing visibility or bringing over old noise.

---

## 1. Objective
A SIEM migration is not a technical lift-and-shift. Before onboarding a single log source or rewriting a rule, you have to sit down with the client and investigate what they actually have today—their infrastructure, current EPS, active log types, parser support in Google SecOps, and how their existing rules map to real risks. This blueprint lays out the step-by-step discovery, categorization, pilot/POC, and phase-wise rollout approach I use to move from QRadar or Splunk to Google SecOps cleanly.

---

## 2. End-to-End Migration & Decision Flow

```mermaid
flowchart LR
    A(["Client Discovery<br/>Current SIEM (QRadar/Splunk)<br/>Infra, EPS & Rule Inventory"])

    subgraph DISC_LAYER ["1. Discovery, Categorization & Rule Mapping"]
        direction LR
        B["Log Source Audit<br/>(High-Volume vs. Legacy)"] --> C["Parser Gap Analysis<br/>(Default vs. Custom vs. Unsupported)"]
        C --> D["Rule Rationalization<br/>(Map 1,000+ Legacy Rules<br/>to UDM / YARA-L)"]
        D --> E["Prioritization & Wave Plan<br/>(Critical Sources First)"]
    end

    A -- "Workshop &<br/>Data Collection" --> B
    E -. "Approved Scope<br/>& Success Criteria" .-> P

    subgraph ROLLOUT_LAYER ["2. Pilot / POC & Phased Migration"]
        direction LR
        P["Phase 1: Pilot / POC<br/>(1–2 Target Sources/Clients)"] --> V{"POC Validation Gate<br/>(Client Sign-Off)"}
        V -- "1. Passed (Parity OK)" --> W1["Wave Rollout (Phase 2+)<br/>High-Volume & Critical Logs"]
        V -- "2. Parser / Field Gaps" --> W2["Build Custom Parser /<br/>Adjust Mapping & Re-test"]
        V -- "3. Noisy / Low Value" --> W3["Retire, Filter or<br/>Consolidate Legacy Rules"]
    end

    %% Styles
    style A fill:#fee2e2,stroke:#ef4444,stroke-width:2px,color:#7f1d1d
    style DISC_LAYER fill:#eef4ff,stroke:#3b82f6,stroke-width:2px,stroke-dasharray: 5 5
    style ROLLOUT_LAYER fill:#fff7ed,stroke:#f59e0b,stroke-width:2px,stroke-dasharray: 5 5

    style P fill:#fef08a,stroke:#eab308,color:#1f2937
    style V fill:#c4b5fd,stroke:#8b5cf6,color:#2e1065
    style W1 fill:#bfdbfe,stroke:#2563eb,color:#1e3a8a
    style W2 fill:#bfdbfe,stroke:#2563eb,color:#1e3a8a
    style W3 fill:#bfdbfe,stroke:#2563eb,color:#1e3a8a
```

---

## 3. Step 1: Discovery & Investigation Session (Before Touching the Tool)
The migration starts with a dedicated discovery workshop with the client’s SOC, infrastructure, and engineering teams to capture the actual baseline:

* **Current Infrastructure & Volume:** What is the legacy SIEM footprint (QRadar/Splunk), current EPS (Events Per Second), daily GB/TB ingestion, and retention requirements?
* **Active Log Source Inventory:** Which log sources are actually sending data right now, and which are the **high-volume log sources** (e.g., firewalls, proxies, AD, cloud audit logs) driving cost and triage load?
* **Google SecOps Support Check:** For every log type, verify whether it is natively supported in Google SecOps and whether a **default parser** already exists.
* **Legacy & Unsupported Tools:** Identify any custom apps, older appliances, or unsupported log sources and decide early whether to build a custom parser, normalize via BindPlane/OTel, or keep them out of scope for Phase 1.

---

## 4. Step 2: Log Source Categorization & Prioritization
Once discovery is complete, every log source is grouped into a clear priority bucket instead of trying to move everything at once:

| Category | Definition | Priority | Action in Google SecOps |
| :--- | :--- | :--- | :--- |
| **Tier 1: Supported & Default Parser** | High-value, high-volume sources (Entra ID, Okta, AD, Firewall, EDR, Cloud) with out-of-the-box parsers | **High (Pilot & Wave 1)** | Onboard via Direct API Feed (SaaS) or BindPlane/Forwarder (on-prem) and validate UDM fields |
| **Tier 2: Supported, Needs Tuning / Mapping** | Sources with default parsers that require custom fields, regex tweaks, or noise filtering | **Medium (Wave 2)** | Filter junk/chatter before ingestion and adjust parser extensions where needed |
| **Tier 3: Unsupported / Legacy Sources** | Old internal apps or niche tools with no default parser | **Low (Wave 3 or Retire)** | Decide with client: build custom parser, log to cold storage for compliance, or decommission |

---

## 5. Step 3: Legacy Rule Mapping & Rationalization (Handling 1,000+ Rules)
If a client has 1,000 rules in QRadar (or hundreds of saved searches in Splunk), converting them 1-to-1 wastes time and drags old noise into Google SecOps. Each rule goes through a mapping and validation review:

1. **Inventory & Deduplicate:** Export all active rules, check when they last fired, and group duplicates that look for the same behavior on different log sources.
2. **Categorize Every Rule:**
   * **Migrate & Rewrite:** Active, high-value detections converted into clean **YARA-L 2.0** rules using UDM.
   * **Consolidate:** Multiple legacy vendor-specific rules combined into one source-agnostic UDM rule.
   * **Retire / Drop:** Broken, noisy, or outdated rules tied to decommissioned apps (client signs off before dropping).
3. **Map Dependencies:** Tie each prioritized rule back to its required log source and parser category so we never try to migrate a rule before its logs are cleanly parsed.
4. **Validation Criteria:** Define upfront how we will test each migrated rule (sample event replay, historical lookback, alert volume comparison, and SOC analyst review).

---

## 6. Step 4: Pilot / POC Onboarding (Before Full Rollout)
Instead of committing the whole environment immediately, run a focused **Pilot / POC** first:

* **Scope:** Pick **1–2 representative log sources or client environments** (ideally a mix of one high-volume source and one identity/SaaS source) plus a small batch of mapped YARA-L rules.
* **What We Prove:**
  * Ingestion reliability and accurate EPS/volume tracking.
  * Clean UDM parsing (no missing critical fields like user, IP, or action).
  * Rule validation: alerts fire as expected without flooding the SOC.
  * End-to-end handoff into SOAR playbooks (if in scope).
* **Validation Gate (3 Outcomes):**
  * **`1. Passed (Parity OK)`:** Client signs off on the POC approach and we lock in the wave schedule.
  * **`2. Parser / Field Gaps`:** Fix parser mappings or build extensions before moving forward.
  * **`3. Noisy / Low Value`:** Tune thresholds, add exclusions, or retire low-value legacy rules.

---

## 7. Step 5: Phase-Wise Migration Rollout
Once the pilot is approved, the remaining environment moves in structured waves:

* **Wave 1 (Core & High-Volume):** Critical identity, endpoint, cloud, and perimeter firewall logs + Tier 1 mapped YARA-L rules.
* **Wave 2 (Secondary & Custom-Tuned):** Remaining supported apps, custom parser extensions, and consolidated detections.
* **Wave 3 (Legacy & Cleanup):** Agreed unsupported/niche sources, final historical retention checks, and controlled decommissioning of legacy QRadar/Splunk rules after SOC sign-off.

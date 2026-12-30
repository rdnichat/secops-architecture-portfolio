# Enterprise Multi-SIEM to Google SecOps Migration Blueprint

**Scope:** Splunk, IBM QRadar, & FortiSIEM → Google SecOps (Chronicle SIEM & SOAR)  
**Focus:** Parallel Ingestion, Bindplane (OTel), UDM Normalization, YARA-L 2.0 Translation, SOAR & Bidirectional ITSM Sync

---

## 1. End-to-End Architecture & SOAR Flow

```mermaid
flowchart TB
    subgraph SRC["1. Telemetry, Cloud & App Services"]
        CLOUD["Cloud & App Services<br/>AWS: CloudTrail, GuardDuty, VPC Flow, WAF, EKS<br/>Azure: Entra ID, Activity, Event Hubs, App Service, App Gateway<br/>GCP: Cloud Audit, Cloud Run, Apigee, GKE, SCC"]
        SAAS["Identity & SaaS<br/>Okta, M365, Google Workspace, Zscaler, CrowdStrike"]
        ONPREM["On-Premises & Legacy SIEM Feeds<br/>Windows (WinCollect/OTel), IIS/SQL/DNS, Firewalls, Syslog"]
    end

    subgraph ING["2. Ingestion & Parallel Forwarding Layer"]
        BP["Bindplane (OTel Collector) & Cloud Connectors<br/>(S3/SQS, Event Hubs, Direct GCP Feed, Static IP Swap)"]
        OPT["Pipeline Filtering & Routing<br/>(Drop Debug Noise ~20-22%, Archive Raw to GCS)"]
        CLOUD --> BP
        SAAS --> BP
        ONPREM --> BP --> OPT
    end

    subgraph LEG["3. Legacy SIEMs (Parallel Run)"]
        SPL["Splunk / ES<br/>(outputs.conf / Heavy Forwarder)"]
        QR["IBM QRadar<br/>(DSMs / AQL / Offenses)"]
        FS["FortiSIEM<br/>(Collectors / Workers / CMDB)"]
    end

    subgraph SEC["4. Google SecOps SIEM"]
        UDM["UDM Normalization<br/>(800+ Default & Custom Parsers)"]
        DET["Detection Engine<br/>(YARA-L 2.0, Curated Rules, MITRE ATT&CK, UEBA)"]
        TI["Google Threat Intel / Mandiant<br/>& Gemini in SecOps"]
        OPT -->|"Parallel Feed"| LEG
        OPT -->|"HTTPS Chronicle API / WIF"| UDM --> DET
        TI --> DET
    end

    subgraph SOAR["5. Google SecOps SOAR & Bidirectional ITSM"]
        ING_S["SOAR Alert Grouping & Case Creation<br/>(YARA-L Alerts + Legacy SIEM Connectors)"]
        PLAY["Automated Playbooks<br/>(Enrich: GTI/EDR/IAM -> Contain: Isolate/Block/Revoke)"]
        ITSM["Bidirectional ITSM / ITOM<br/>(ServiceNow, Jira, BMC Remedy, OpsRamp)"]
        DET --> ING_S
        LEG -.->|"Transition Connector"| ING_S
        ING_S --> PLAY <-->|"2-Way Ticket & Status Sync"| ITSM
    end

    subgraph CUT["6. Validation, Cutover & Steady State"]
        GNG{"Go / No-Go Gate<br/>(>50% EPS in 30m, 24h Parity, UAT)"}
        SOC["Steady-State SOC<br/>(L1/L2/L3 Triage, Weekly Tuning, QBRs)"]
        DECOM["Decommission Legacy Collectors<br/>& Archive Data (Read-Only / GCS)"]
        ITSM --> GNG
        GNG -->|"Approve"| SOC
        GNG -->|"Approve"| DECOM
        GNG -->|"Rollback"| LEG
    end
```

---

## 2. Source-SIEM Specific Migration Tracks

| Legacy Platform | Key Migration & Architecture Steps | Detection & Content Translation | Decommissioning Focus |
| :--- | :--- | :--- | :--- |
| **Splunk (Enterprise / ES / Phantom)** | • Configure Heavy Forwarders (`outputs.conf`) with the Splunk CIM Add-on to forward syslog/raw events to Bindplane during parallel runs.<br>• Upgrade `TA-Siemplify` add-on if pulling Splunk ES Notable Events into SOAR during transition. | • Convert SPL searches and correlation rules into **YARA-L 2.0** (`events`, `match`, `outcome`, `condition`) using Google SecOps Labs' SPL → YARA-L Translator.<br>• Migrate Splunk Phantom playbooks to Google SecOps SOAR. | • Archive historical Splunk buckets to cold cloud storage (GCS/S3) before retiring indexers and search heads. |
| **IBM QRadar (On-Prem / QRoC)** | • Inventory log sources, DSMs, custom event properties, and EPS baselines.<br>• Stage Bindplane/collectors on temporary dynamic IPs, then swap to the legacy collector's static IP at cutover to avoid firewall changes. | • Translate AQL queries, correlation rules, building blocks, and reference sets into **YARA-L 2.0** rules and reference lists.<br>• Map QRadar Offenses to Google SecOps cases. | • Keep QRadar in read-only/low-EPS archive mode for compliance lookbacks or export raw logs to GCS, then shut down legacy collectors. |
| **FortiSIEM** | • Inventory virtual collectors, worker servers, and CMDB organizations.<br>• Configure custom parsers for proprietary sources during transition and validate WinCollect/expanded agents (IIS, DNS, Exchange). | • Map FortiSIEM correlation rules and incident categories to **YARA-L 2.0** and Curated Detections.<br>• Use the FortiSIEM Incidents Connector in SOAR for phased cutover. | • Shut down worker servers and remove CMDB objects (keeping the org shell if needed for historical lookups) to stop device/EPS licensing costs. |

---

## 3. Cloud, App Services & SaaS Ingestion Matrix

* **Google Cloud (GCP) — Direct Ingestion:** Cloud Audit Logs (`GCP_CLOUDAUDIT`), Cloud Logging (`GCP_CLOUD_LOGGING`), VPC Flow Logs, Cloud NAT, Cloud DNS, Cloud NGFW, Cloud IDS, Security Command Center (SCC), Cloud Run (`GCP_RUN`), Apigee, Cloud SQL, GKE, and Cloud Load Balancing.
* **Amazon Web Services (AWS) — S3 + SQS/SNS Feeds:** AWS CloudTrail (`AWS_CLOUDTRAIL`), GuardDuty, Security Hub, IAM Access Analyzer, AWS WAF, VPC Flow Logs, S3 access logs, CloudWatch, and EKS/ECS container logs.
* **Microsoft Azure — Event Hubs & API Feeds:** Entra ID (Azure AD) Sign-in & Audit Logs, Azure Activity Logs, Microsoft Defender XDR / Defender for Cloud, App Service (`AZURE_APP_SERVICE`), Application Gateway (`AZURE_GATEWAY`), Azure Firewall, Cosmos DB, Azure DevOps Audit (`AZURE_DEVOPS`), NSG/VNet Flow Logs, and Key Vault.
* **On-Premises, Identity & SaaS — Bindplane (OTel) & API Feeds:** With the legacy Chronicle forwarder moving toward deprecation (EOL January 2027), **Bindplane (OpenTelemetry)** over the HTTPS Chronicle API (WIF or Service Account auth) is the standard path for on-prem sources: Windows Event Logs (`4624`, `4625`, `4672`, `4703`, `4740`, `4768`, `4769`, `4776`), IIS/DNS/Exchange, Okta, Google Workspace, M365, CrowdStrike Falcon, Zscaler, Cloudflare, and CyberArk PAM.

---

## 4. SOAR & Bidirectional ITSM Flow

1. **Alert Ingestion & Case Grouping:** YARA-L detections (plus transitional Splunk/QRadar/FortiSIEM connectors) feed into SOAR, where related alerts are automatically grouped into a single Case to prevent ticket storms.
2. **Automated Enrichment:** Playbooks query Google Threat Intelligence (GTI) / Mandiant, EDR (CrowdStrike), IAM (Entra ID / Okta), and WHOIS/Asset CMDB to attach user, host, and IOC context.
3. **Automated Containment & Response:** Based on severity and approval gates, playbooks execute actions across EDR (host isolation), IAM (revoke session / disable user), Email (quarantine message), and Firewall/WAF (block IP).
4. **Bidirectional ITSM / ITOM Integration:** Connect SOAR via API to ServiceNow, Jira, BMC Remedy, or OpsRamp, synchronizing ticket creation, priority, assignee/resolver groups, work notes, and closed statuses in both directions.
5. **AI-Assisted Investigation & UAT:** Use Gemini in Security Operations for automated case summarization, and validate end-to-end alert-to-ticket creation during UAT before the Go / No-Go gate.

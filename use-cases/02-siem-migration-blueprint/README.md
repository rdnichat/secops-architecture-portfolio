```mermaid
mindmap
  root((QRadar to Google SecOps Migration))
    Phase 1 - Initiation & Assessment
      Inventory QRadar Environment
        Log sources & DSMs
        Baseline EPS & GB per day
        Device count verification
      Audit Use Cases & Content
        Keep or rebuild rules
        Consolidate or retire
      Historical Data Strategy
        Read-only QRadar archive
        Export raw logs to GCS
      Governance & RACI
        Change windows & SLAs
        Rollback criteria
    Phase 2 - Foundation & Integration
      SecOps Tenant & GCP IAM
        Roles & group mapping
        Service account credentials
      Ingestion Infrastructure
        Bindplane & forwarder VMs
        Firewall & Private Service Connect
        Dual-destination forwarding
      SOAR & ITSM Integration
        BMC Remedy, Jira, ServiceNow, OpsRamp
        Google Threat Intel & Mandiant
        End-to-end test alert
    Phase 3 - Wave-Based Onboarding
      Pilot Wave
        Cloud telemetry - Okta, Entra ID, GCP, AWS
        Small batch on-prem devices
      Wave 1 to Wave N Rollout
        WinCollect & expanded agents
        Reuse static IPs on shippers
      Parsing & Normalization
        Default & custom UDM parsers
      Detection Engineering
        Rebuild rules in YARA-L
        Map to MITRE ATT&CK
        Filter noise - 20 to 22 pct reduction
    Phase 4 - Parallel Validation & Tuning
      Side-by-Side Execution
        Zero detection-coverage gap
      Volume & Parity Checks
        Over 50 pct expected EPS in 30 mins
        24-hour stability check
      Tuning & UAT
        Suppress false positives
        Analyst case reconstruction
      Go or No-Go Gate
        Stakeholder sign-off per wave
    Phase 5 - Cutover & Decommissioning
      SOC Operations Shift
        L1, L2, L3 triage in SecOps
        Dashboards & scheduled reports
      Legacy Retirement
        Shut down legacy collectors
        Archive or retire QRadar
      Steady-State Governance
        Weekly detection tuning
        Monthly SOC reporting
        Log-source health monitoring

        ```

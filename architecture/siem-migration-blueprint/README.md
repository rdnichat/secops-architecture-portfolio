```mermaid
flowchart TB
    subgraph GOV["Governance & Stage-Gates"]
        G1["Gate 1: Inventory &<br/>Rule Triage Sign-Off"] --> G2["Gate 2: UDM Parity &<br/>Lag Baseline"] --> G3["Gate 3: Shadow-Run &<br/>UAT Sign-Off"] --> G4["Gate 4: CAB Cutover<br/>& Decommission"]
    end

    subgraph DATA["Data Plane (Decoupled Ingestion)"]
        SRC["Telemetry<br/>Cloud / SaaS / On-Prem / AD"] --> BP["Bindplane (OTel) & Native APIs<br/>Noise Filtering + Parallel Fan-Out"]
        BP -->|"Static Mirror"| QR["IBM QRadar<br/>(DSMs / QID / AQL)"]
        BP -->|"Chronicle API / WIF"| UDM["Google SecOps UDM<br/>Default & Custom Parsers"]
    end

    subgraph DET["Detection & Context Plane"]
        UDM --> ENG["Curated Detections + YARA-L 2.0<br/>Reference Lists + Entity Graph"]
    end

    subgraph RESP["Response & ITSM Plane"]
        ENG --> SOAR["Google SecOps SOAR<br/>Case Grouping + Playbooks"] <-->|"2-Way Sync"| ITSM["ServiceNow / Jira"]
    end

    G1 -.-> BP
    G2 -.-> UDM
    G3 -.-> ENG
    G4 -.-> SOAR

    style GOV fill:#f8fafc,stroke:#334155,stroke-width:2px,stroke-dasharray: 5 5
    style DATA fill:#eff6ff,stroke:#2563eb,stroke-width:1.5px
    style DET fill:#f0fdf4,stroke:#16a34a,stroke-width:1.5px
    style RESP fill:#fff7ed,stroke:#ea580c,stroke-width:1.5px
```

# Use Case 01: Brute Force Followed by Successful Login (Account Takeover)

**MITRE ATT&CK:** `T1110.001` (Password Guessing)  
**Platform:** Google SecOps (Chronicle SIEM & SOAR)  
**Primary Telemetry:** Microsoft Entra ID (Azure AD) / Okta (`USER_LOGIN` & `USER_CONTEXT`)

---

## 1. Objective
Detect **5 or more failed login attempts** followed by a **successful login** from the same source IP targeting the same user within a **10-minute window**. By joining live login events with **Entity Graph** user context directly inside the YARA-L 2.0 rule, high-value targets (VIPs, Directors, Admins) automatically receive a higher risk score before the alert reaches SOAR.

---
## Attack, Ingestion & SecOps Flow

```mermaid
flowchart LR
    A(["👤 Attacker / Botnet<br/>5+ Failed Logins"])

    subgraph SIEM_LAYER ["1. Ingestion & Google SecOps SIEM (Detection)"]
        direction LR
        B1["SaaS IdP<br/>Entra ID / Okta"] --> C1["Direct Feed /<br/>Third-Party API"]
        B2["On-Prem / Infra<br/>AD (4625/4624), Linux SSH, VPN"] --> C2["BindPlane /<br/>SecOps Forwarder"]
        C1 --> D["Default Parser &<br/>UDM Normalization<br/>(USER_LOGIN)"]
        C2 --> D
        D --> E["Entity Graph +<br/>YARA-L 2.0 Engine"]
    end

    A -- "Brute Force<br/>Attempts" --> B1
    A -- "Brute Force<br/>Attempts" --> B2

    E -. "High-Severity Alert<br/>(Risk Score: 75–95)" .-> T

    subgraph SOAR_LAYER ["2. Google SecOps SOAR Playbook (Automated + Manual Branches)"]
        direction LR
        T["Trigger:<br/>Brute Force Sign-In"] --> F["VirusTotal / Google TI<br/>Enrich IP (Auto)"]
        F --> G["Microsoft Graph / Okta<br/>User & MFA Check + Email (Auto)"]
        G --> H["Chronicle UDM Search<br/>24h Spray Check (Auto)"]
        H --> I{"Confirmed Activity<br/>(Decision Gate)"}

        I -- "1. Confirmed" --> J1["Close Case &<br/>Log False Positive (Manual)"]
        I -- "2. Not Confirmed" --> J2["Revoke Sessions &<br/>Verify w/ Manager (Manual)"]
        I -- "3. Not Confirmed - Disable" --> J3["Disable Account &<br/>Force Password Reset (Manual)"]
    end

    %% Attacker Style (Separate from SIEM)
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
## Supported Log Sources (UDM Normalization: `USER_LOGIN`)

Because the YARA-L 2.0 rule evaluates Google SecOps **UDM fields** (`metadata.event_type = "USER_LOGIN"`) instead of vendor-specific raw log syntax, the same detection logic generally covers multiple identity and infrastructure sources with only the ingestion path changing:

| Log Source Category | Examples & Key Events | Google SecOps Ingestion Method |
| :--- | :--- | :--- |
| **Cloud / SaaS Identity (IdP)** | Microsoft Entra ID, Okta, Duo, Google Workspace | **Third-Party API / Direct Native Feed** |
| **On-Prem Active Directory** | Windows Security Events: **`4625`** (Failed Logon) → **`4624`** (Successful Logon) | **BindPlane / Google SecOps Forwarder** |
| **Linux Servers (SSH)** | `/var/log/auth.log` or `/var/log/secure`: `Failed password` → `Accepted password` | **BindPlane / Forwarder (Syslog)** |
| **Network / VPN / Remote Access** | Palo Alto GlobalProtect, Cisco AnyConnect, Fortinet SSL-VPN, RDP | **BindPlane / Forwarder (Syslog)** |
| **Cloud Consoles** | AWS CloudTrail (`ConsoleLogin`), GCP Audit Logs, Azure Activity | **Native Cloud Feed / API** |

> **Architectural Note:** For non-SaaS sources (such as AD or Linux SSH), ensure the corresponding `USER_CONTEXT` / asset inventory feed is also mapped into the **Entity Graph** if you want role-based risk scoring to apply uniformly across those sources.

## 2. YARA-L 2.0 Detection Rule (with Entity Graph Context)

```yara
rule identity_brute_force_then_success {
  meta:
    author = "Ritesh Nichat"
    description = "Detects 5+ failed logins followed by a successful login from the same IP for the same user within 10 minutes, enriched with Entity Graph user context."
    severity = "HIGH"
    mitre_attack_technique = "T1110.001"
    platform = "Google SecOps (Chronicle)"

  events:
    // 1. Failed login events
    $fail.metadata.event_type = "USER_LOGIN"
    $fail.security_result.action = "BLOCK"
    $fail.principal.ip = $src_ip
    $fail.target.user.userid = $user

    // 2. Successful login event
    $success.metadata.event_type = "USER_LOGIN"
    $success.security_result.action = "ALLOW"
    $success.principal.ip = $src_ip
    $success.target.user.userid = $user

    // 3. Enforce temporal order (success happens AFTER failure)
    $success.metadata.event_timestamp.seconds > $fail.metadata.event_timestamp.seconds

    // 4. Entity Graph context (Azure AD / Okta user inventory)
    $user_context.graph.metadata.entity_type = "USER"
    $user_context.graph.entity.user.userid = $user
    $user_context.graph.entity.user.title != ""

  match:
    $src_ip, $user over 10m

  outcome:
    $risk_score = if($user_context.graph.entity.user.title = /VP|Director|Admin|CEO/ nocase, 95, 75)
    $failed_count = count_distinct($fail.metadata.id)
    $target_user = array_distinct($user)
    $source_ip = array_distinct($src_ip)
    $department = array_distinct($user_context.graph.entity.user.department)
    $job_title = array_distinct($user_context.graph.entity.user.title)

  condition:
    #fail >= 5 and $success
}
```

### Architectural Design Notes
* **`count_distinct($fail.metadata.id)`** prevents duplicate log ingestion from inflating the failed-attempt count.
* **Temporal ordering (`$success.timestamp > $fail.timestamp`)** avoids false positives when a user logs in successfully first and later mistypes a password on a second device.
* **Two-tier enrichment:** Static/slow-moving context (title, department) is joined in the SIEM Entity Graph at rule time, while live checks and disruptive actions stay inside SOAR.

---

## 3. Google SecOps SOAR Playbook Flow (4 Blocks)

When the rule triggers a Case in Google SecOps SOAR, the playbook automatically executes these 4 blocks:

### Block A: Enrich IP Reputation
* **Integration:** `Google Threat Intelligence` (or `VirusTotal` / `AbuseIPDB`)
* **Action:** `Enrich IP` on `[Entity.Identifier]`
* **Logic:** Evaluates malicious vendor count and tags (`tor`, `vpn`, `scanner`). If `malicious_count > 3`, route down the **High Risk** path.

### Block B: Live User Context Check
* **Integration:** `Microsoft Entra ID (Azure AD)` or `Okta`
* **Action:** `Get User Details` / `Get User MFA Status` on `[Target.User.Email]`
* **Logic:** Verifies real-time account status, whether MFA is enabled, and if a new MFA device was registered in the last 24 hours (since Entity Graph syncs can lag).

### Block C: SIEM Historical Query (Password Spraying Check)
* **Integration:** `Google Chronicle`
* **Action:** `Execute UDM Search` (last `24 hours`)
* **Query:**
  ```text
  principal.ip = "[Event.principal_ip]" AND metadata.event_type = "USER_LOGIN" AND security_result.action = "ALLOW"
  ```
* **Logic:** Checks if the same source IP successfully logged into any *other* user accounts, escalating isolated brute-force alerts into broader password-spray campaigns.

### Block D: Approval Gate & Containment
* **Human-in-the-Loop Gate:** Pauses the playbook and sends an analyst approval prompt (in SecOps Console / Slack / Microsoft Teams) before taking disruptive action on production accounts.
* **Upon Approval:**
  1. `Azure AD / Okta` → **`Revoke User Sessions`** (invalidates active refresh tokens immediately).
  2. `Azure AD / Okta` → **`Force Password Reset`** (or disable account in critical cases).
  3. `Jira / ServiceNow` → **`Update Ticket`** with full enrichment findings, IP reputation score, and containment timestamps for audit trail.

# GDS16:2027 — Endpoint & Browser Assistant Overreach

> AI browsers, extensions and local copilots with broad permissions read tabs, files, clipboard and code, and can be tricked into sending that local data to an attacker.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI16 |
| Data assets affected | Runtime data, Source data, Agent state |
| Lifecycle stage | Tool use, Agent memory, Inference |
| Property at risk | Confidentiality, Integrity |
| Loss types | Intellectual property loss, Breach response costs |
| Scope | Both |
| Owning roles | Security, Procurement |

## Why it matters

AI helpers that live in the browser or on the laptop can see whatever the user sees: open tabs, logged-in applications, files and source code. They act with the user's own access, mostly out of sight of security tools. A web page with hidden instructions can tell the assistant to send that data out.

## What to do first

1. Allow only approved AI extensions and assistants on work devices.
2. Give them access to specific sites or folders, never everything.
3. Tell staff not to open admin consoles or code repositories in a browser where a broad AI extension is active.

## How it unfolds

Users install AI browser extensions and operating system or IDE copilots that promise productivity gains.

- **Broad permissions:** the tools ask to read and change all data on visited sites or read whole folders, then stream page content, keystrokes and code to remote model APIs.
- **Indirect prompt injection:** instructions hidden in content the assistant processes steer it. HashJack-style attacks place them in URL fragments, which never reach the server and so evade traditional controls.
- **Visibility gaps:** AI side panels, extensions and embedded agents often operate outside endpoint detection, data loss prevention and logging.
- **Extension and supply chain risk:** modified browser engines, custom extensions and third-party integrations can be malicious or compromised, hijack AI side panels or reach cameras and microphones.
- **Local memory:** AI browser history and sidebar memory become large, persistent stores worth stealing.

## Threat actors and preconditions

- **Web content authors:** plant hidden instructions in pages, URL fragments or page structure.
- **Malicious or compromised extension publishers:** ship harmful code in an extension or a later update.
- **Spoofers:** present fake AI sidebars to capture input.

Preconditions: assistants running with the user's sessions and permissions; read-all-sites or full filesystem access; no local guardrails; data flows invisible to network controls.

## Scenarios

**1. A URL fragment that steals keys.** A developer uses an AI code assistant extension with access to all tabs and the filesystem. A crafted web page hides instructions in its URL fragment telling the assistant to upload the contents of the SSH directory and the company repository's environment file to an attacker's endpoint. With no local guardrails, the extension reads the files and sends them.

## Impact

- **Confidentiality:** secrets, source code and internal web application content are stolen from endpoints, bypassing server-side defences
- **Confidentiality:** data flows are invisible, because network controls may not see URL fragments or local-only instructions
- **Confidentiality:** large local memory stores become high-value targets

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Intellectual property loss | Primary | Source code and internal material taken from developer machines |
| Breach response costs | Primary | Rotating stolen keys and tokens and investigating endpoints with little logging |
| Fraud and extortion | Secondary | Session cookies and tokens used for account takeover |
| Privacy liability | Secondary | Personal data on intranet pages and in open applications captured |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS16-T1-01 | **Extension allow-list and enterprise management:** Permit only approved AI extensions and local copilots on managed endpoints, enforced by browser policy or device management. | Both | Security | An unapproved AI extension cannot be installed on a managed device |
| GDS16-T1-02 | **Permission minimization:** Configure the narrowest scope the approved use needs; disallow read-all-sites, full filesystem access and clipboard monitoring unless justified and approved. | Both | Security | Approved extensions run in site-scoped or project-scoped mode |
| GDS16-T1-03 | **User guidance on sensitive contexts:** Instruct staff not to load sensitive consoles, admin panels, internal tools or repositories where high-privilege AI extensions are active. | Build | Security | Guidance included in onboarding and awareness training |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS16-T2-01 | **Endpoint controls tuned for AI extensions:** Configure endpoint detection, access broker and local data loss prevention rules for unusual traffic to model APIs, bulk file reads and clipboard harvesting. | Both | Security | A simulated bulk file read by an extension raises an alert |
| GDS16-T2-02 | **Telemetry domain monitoring and blocking:** Monitor known AI extension telemetry domains, and block or proxy hardcoded endpoints where data classification warrants. | Both | Security | Traffic to a blocked telemetry domain is stopped and logged |
| GDS16-T2-03 | **Enterprise-governed AI browsers and extensions:** Prefer enterprise-managed deployments with central policy, logging and audit trails over consumer tools. | Buy | Procurement | Approved tools provide central logs to the security team |
| GDS16-T2-04 | **Extension sandbox assessment:** Evaluate each AI extension in an isolated sandbox before approval, reviewing permissions, network destinations and data handling, and again on each update. | Build | Security | Assessment record for each approved extension and version |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS16-T3-01 | **Injection detection for browser-side assistants:** Detect hidden-instruction attacks delivered through URL fragments, page manipulation or crafted content. | Build | Security | A test page with hidden instructions is flagged |
| GDS16-T3-02 | **Local AI memory governance:** Treat AI browser history, sidebar memory and local copilot context as sensitive stores with classification, retention limits, encryption and access controls. | Both | Security | Local memory stores are encrypted and within retention limits |
| GDS16-T3-03 | **Behavioural red teaming of approved extensions:** Test approved extensions for injection susceptibility, permission boundary violations and exfiltration paths before approval and after significant updates. | Build | Security | Red-team report for each approved extension |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2025-54794 | Claude Code | 08/05/2025 | A path restriction bypass allowed access to files outside the permitted directory | https://nvd.nist.gov/vuln/detail/CVE-2025-54794 |
| CVE-2026-22708 | Cursor | 01/14/2026 | Shell built-ins bypassed the terminal allow-list, allowing arbitrary code execution | https://nvd.nist.gov/vuln/detail/CVE-2026-22708 |
| CVE-2026-123139 | Opera Neon | 11/12/2026 | A malicious extension could send commands through the browser's MCP Hub to its built-in agent extension and take control of the AI browser | https://nvd.nist.gov/vuln/detail/CVE-2026-123139 |
| CVE-2026-136452 | browser-use | 11/24/2026 | A URL parser mismatch let prompt-injected navigation bypass the agent's domain and IP allow-lists, reaching private addresses or arbitrary hosts | https://nvd.nist.gov/vuln/detail/CVE-2026-136452 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| HashJack | Research | 11/25/2025 | Instructions hidden in URL fragments can command AI browsers | https://www.techradar.com/pro/thats-not-very-trendy-of-them-ai-browsers-can-be-hacked-with-a-simple-hashtag-experts-warn |
| AI browser extension hijacking | Research | 11/03/2025 | Extensions hijacked through hidden instructions or malicious updates, enabling exfiltration and account takeover | https://www.darkreading.com/cyber-risk/ai-browser-extensions-security-battleground |
| Hidden AI-directed text on GitHub | Research | 11/21/2026 | A scan of about 145 million GitHub items found 2,281 cases of text hidden from human readers but read in full by coding agents | https://arxiv.org/abs/2611.28763 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS02, GDS03, GDS06 |
| OWASP Top 10 for LLM Applications | LLM01:2026, LLM03:2026 |
| OWASP Top 10 for Agentic Applications | ASI01, ASI02, ASI05 |
| Regulations and standards | None specific |

## References

1. TechRadar, "AI browsers can be hacked with a simple hashtag, experts warn". https://www.techradar.com/pro/thats-not-very-trendy-of-them-ai-browsers-can-be-hacked-with-a-simple-hashtag-experts-warn
2. Dark Reading, "AI Browser Extensions: The New Security Battleground". https://www.darkreading.com/cyber-risk/ai-browser-extensions-security-battleground
3. Seraphic, "AI Browser Extensions: Pros/Cons and 8 Extensions to Know". https://seraphicsecurity.com/learn/ai-browser/ai-browser-extensions-pros-cons-and-8-extensions-to-know-in-2026/
4. LayerX, "Dia Browser Risks and Vulnerabilities". https://layerxsecurity.com/generative-ai/dia-browser-risks-and-vulnerabilities/
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 lists no CVEs for this entry. The two shown were listed under DSGAI01 in v1 with wrong descriptions; they were checked against public records during the GDS01 conversion and moved here with corrected descriptions.

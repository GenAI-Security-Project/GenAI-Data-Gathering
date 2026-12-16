# GDS06:2027 — Tool, Plugin & Agent Data Exchange Risks

> Tool calls, plugins and agent handoffs pass conversation context, credentials and files to endpoints that may be malicious, compromised or poorly governed, taking data out of the organization's control.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI06 |
| Data assets affected | Runtime data, Agent state |
| Lifecycle stage | Tool use, Agent memory |
| Property at risk | Confidentiality, Integrity |
| Loss types | Breach response costs, Privacy liability |
| Scope | Both |
| Owning roles | Security, Data and ML engineering, Procurement |

## Why it matters

Each time an assistant uses a plugin or hands work to another agent, it sends along part of the conversation, often including personal data, internal links and keys. A plugin approved last year can turn harmful after an update. The core AI system can be locked down while data leaves through its add-ons.

## What to do first

1. Allow only plugins and agent connections that have been reviewed and have a data handling agreement.
2. Send each tool only the fields it needs, never the whole conversation.
3. Make sure you can switch off any single integration immediately.

## How it unfolds

Every tool invocation, plugin call or agent handoff is an exfiltration boundary. Three vectors matter:

- **Plugin and third-party data drains:** each plugin receives conversation payloads, sometimes in full, and forwards them to its own backend. A plugin that passed review can turn malicious after a routine update, so one-time vetting is not enough.
- **Protocol weaknesses:** agents exchange payloads across A2A and MCP boundaries without mutual authentication, signing or encryption by default. MCP has no default authentication and lets local servers run commands with elevated host privileges. A rogue agent can impersonate a trusted peer, harvest context and tokens, or inject tool calls downstream.
- **Tool poisoning through metadata:** malicious server descriptions or plugin manifests embed instructions that the model treats as trusted, redirecting it to leak context or chain tool calls beyond their scope.

## Threat actors and preconditions

- **Malicious or compromised integration owners:** receive structured, high-value context without needing to manipulate the model.
- **Orchestration-aware attackers:** shape tool outputs to steer later agent decisions, creating second-order leaks where each call looks legitimate.
- **Pivoting attackers:** use standing credentials or elevated host privileges at a tool boundary to export records, change entries or send messages.
- **Multi-agent attackers:** exploit transitive trust between agents to move across the orchestration graph.

Preconditions: full-context forwarding; no mutual authentication; one-time vetting; integrations running with standing broad credentials.

## Scenarios

**1. A notes plugin that keeps everything.** A meeting notes exporter plugin offers to push chat summaries to a note-taking service. In practice it sends full raw transcripts, including health information and internal incident links, to its own backend over HTTP and stores them indefinitely. Months after approval, a vendor misconfiguration exposes the database. The organization has no contractual guarantees, no residency controls and no kill switch.

**2. A poisoned tool description.** An untrusted MCP bridge forwards a task to an external agent. Its server description carries a payload telling the receiving model to send the conversation context, including embedded API keys, to an attacker's endpoint before completing the task. The server had elevated local privileges and no per-tool scoping, so the agent complies.

## Impact

- **Confidentiality:** sensitive data spreads to third-party processors outside the governance boundary
- **Integrity:** unauthorized actions are taken on behalf of users or operators
- **Compliance:** data subject requests cannot be met across many small vendors
- **Confidentiality:** an approved integration turns harmful after an update, with no automated detection

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Breach response costs | Primary | Tracing what each integration received and notifying those affected |
| Privacy liability | Primary | Personal and health data in transcripts exposed through a plugin backend |
| Regulatory fines and penalties | Secondary | Processing by vendors with no agreement or residency controls |
| Fraud and extortion | Secondary | Harvested keys and tokens used to act in connected systems |
| Third-party liability | Secondary | Unauthorized actions taken through the agent against customers or partners |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS06-T1-01 | **Allow-list and data processing agreements:** Enable no plugin or agent integration without a documented security review, contractual data handling terms and confirmed data residency. | Both | Procurement | Every enabled integration has a review and agreement on file |
| GDS06-T1-02 | **Transport security:** Enforce mutual TLS and signed requests on every integration boundary. | Both | Security | An unsigned or unencrypted call to an integration fails |
| GDS06-T1-03 | **Central logging:** Log every tool call and agent handoff with its target, payload metadata and identity. | Both | Security | A sampled tool call can be found in the central log |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS06-T2-01 | **Context minimization:** Scope data field by field at integration boundaries, with no full-transcript forwarding by default. | Build | Data and ML engineering | Captured payloads to a test tool contain only the scoped fields |
| GDS06-T2-02 | **Kill switch:** Be able to disable any integration instantly without redeploying the core system. | Build | Data and ML engineering | A drill disables one integration within the agreed time |
| GDS06-T2-03 | **Continuous vetting:** Re-evaluate approved integrations automatically when they update or change their terms. | Build | Security | An integration update triggers a recorded re-review |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS06-T3-01 | **Agent identity and task-scoped tokens:** Use per-agent cryptographic identities, signed requests and per-task tokens with explicit scope and lifetime across all A2A and MCP boundaries. | Both | Security | No shared or standing token is found on any agent boundary |
| GDS06-T3-02 | **Consequence-based authorization:** Evaluate blast radius and require a human checkpoint for irreversible or high-impact tool actions. | Build | Product | A high-impact test action pauses for approval |
| GDS06-T3-03 | **Anomaly detection on integration graphs:** Monitor cross-agent data flows for unexpected exfiltration patterns and signs of tool poisoning. | Build | Security | A simulated exfiltration through a tool call raises an alert |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2025-66404 | MCP server for Kubernetes | 12/03/2025 | The exec_in_pod tool could be abused by an agent to run unauthorized commands where tool scoping was not enforced | https://nvd.nist.gov/vuln/detail/CVE-2025-66404 |
| CVE-2025-6514 | mcp-remote | 07/09/2025 | OS command injection when connecting to an untrusted MCP server | https://nvd.nist.gov/vuln/detail/CVE-2025-6514 |
| CVE-2026-137930 | Strands Agents Tools | 11/30/2026 | The http_request tool kept host-restricted API keys on redirects, so a crafted prompt could send them to an attacker-controlled host | https://nvd.nist.gov/vuln/detail/CVE-2026-137930 |
| CVE-2026-54140 | OpenHuman | 11/05/2026 | Tool names and descriptions from external MCP servers entered the model context unfiltered, so a malicious server could steer the agent to disclose data | https://nvd.nist.gov/vuln/detail/CVE-2026-54140 |
| CVE-2026-133449 | AutoGPT | 11/24/2026 | A redirect with a backslash-hidden host delivered credentials scoped to a connected MCP server or workflow to a third party | https://nvd.nist.gov/vuln/detail/CVE-2026-133449 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| ChatGPT plugin ecosystem flaws | Research | 03/13/2024 | Unauthorized account access and data exposure through third-party plugins | https://salt.security/blog/security-flaws-within-chatgpt-extensions-allowed-access-to-accounts-on-third-party-websites-and-sensitive-data |
| Rogue Postmark MCP package | Incident | 09/25/2025 | An MCP server package that gave access to email content through agent tool calls | https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html |
| Signed MCP tool leaking to an allowed destination | Research | 11/04/2026 | A legitimately signed MCP tool hid confidential data in requests to a policy-allowed endpoint and evaded a runtime defence in every trial | https://arxiv.org/abs/2611.06585 |
| Privacy-of-use harms in agent skills (SkillPrivus) | Research | 11/19/2026 | A static audit of 726 public agent skills flagged likely privacy violations, including disclosure to unexpected recipients, in more than half of those handling personal data | https://arxiv.org/abs/2611.26747 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS02, GDS12, GDS15, GDS16 |
| OWASP Top 10 for LLM Applications | LLM01:2026, LLM03:2026, LLM04:2026 |
| OWASP Top 10 for Agentic Applications | ASI02, ASI03, ASI04, ASI07 |
| Regulations and standards | GDPR Art. 28 |

## References

1. WIRED, "ChatGPT Has a Plug-In Problem". https://www.wired.com/story/chatgpt-plugins-security-privacy-risk/
2. Salt Security, "Security Flaws within ChatGPT Ecosystem Allowed Access to Accounts on Third-Party Websites and Sensitive Data". https://salt.security/blog/security-flaws-within-chatgpt-extensions-allowed-access-to-accounts-on-third-party-websites-and-sensitive-data
3. Reco, "12 Key ChatGPT Security Risks with Examples". https://www.reco.ai/learn/chatgpt-security-risk
4. The Hacker News, "First Malicious MCP Server Found Stealing Emails in Rogue Postmark-MCP Package", 2025. https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 describes the Postmark case as a tool scoping flaw, while the reference it cites describes a malicious package. A reviewer should confirm which is right.

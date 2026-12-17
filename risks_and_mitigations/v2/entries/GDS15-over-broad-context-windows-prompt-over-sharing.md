# GDS15:2027 — Over-Broad Context Windows & Prompt Over-Sharing

> Prompts are filled with whole records and documents the task does not need, then sent to external model providers, caches and logs, where one breach exposes all of it.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI15 |
| Data assets affected | Runtime data, Operational exhaust |
| Lifecycle stage | Inference, Telemetry |
| Property at risk | Confidentiality, Compliance |
| Loss types | Privacy liability, Regulatory fines and penalties, Breach response costs |
| Scope | Both |
| Owning roles | Data and ML engineering, Privacy and legal, Procurement |

## Why it matters

To get better answers, systems attach a customer's whole file to every question, even a simple balance enquiry. That file is sent to an outside AI provider, held in caches and written to logs. A breach anywhere along that chain exposes far more than the task needed, and regulators ask why it was sent at all.

## What to do first

1. Send the AI model only the fields the question needs.
2. Mask personal, health and financial identifiers before a prompt leaves your systems.
3. Get retention limits, no-training terms and subcontractor lists in writing from your AI provider.

## How it unfolds

This is the least-data-necessary failure applied to prompts.

- **Prompt stuffing:** teams pack prompts with full user profiles, tickets, transaction histories and document blobs to improve answers.
- **Automatic context:** gateways append rich context, such as a complete customer profile, to every request regardless of the task.
- **Where it goes:** the payloads are sent to external API providers, cached by edge services and logged for debugging.
- **Field creep:** auto-context features expand silently over time through framework defaults and configuration drift.

A breach at the provider, a misconfigured cache or an insider with log access then has a complete view of data that never needed to leave core systems.

## Threat actors and preconditions

- **Provider-side intruders:** compromise a provider account, edge cache, observability stack or logging pipeline and see entire prompt bodies.
- **Insiders and contractors:** harvest prompt telemetry using log access or debugging privileges, without touching core databases.
- **Aggregators:** correlate logs, cached payloads and retained traces across several vendors to rebuild full profiles.

No encryption or model safeguard needs to be defeated. Because the over-sharing is structural, every request is a dense record.

## Scenarios

**1. A whole customer file for a balance check.** A banking assistant includes full identity verification files, address history and account notes in every balance enquiry prompt. The cloud model provider stores prompts for quality monitoring and shares them with subcontractors under its privacy policy. A later incident exposes those logs, revealing far more customer data than the use case required.

## Impact

- **Confidentiality:** personal, health and financial data is massively overexposed to upstream providers and their subcontractors
- **Confidentiality:** breaches are hard to contain, because the data is scattered across logs, caches and analytics pipelines
- **Compliance:** regulators scrutinize exports to third parties that were not necessary for the stated purpose

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Privacy liability | Primary | Full customer records exposed through a provider or log breach |
| Regulatory fines and penalties | Primary | Data sent to third parties beyond what the purpose required |
| Breach response costs | Primary | Tracing data scattered across providers, caches and logs |
| Contractual penalties | Secondary | Customer data passed to subcontractors outside agreed terms |
| Reputational harm | Secondary | Public disclosure that far more data was shared than needed |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS15-T1-01 | **Data minimization at the prompt layer:** Include only the fields the task requires in any prompt to an external provider, with full records and auto-appended profiles off by default. | Build | Data and ML engineering | Sampled outbound prompts contain only fields on the task's allow-list |
| GDS15-T1-02 | **Prompt redaction and masking:** Use gateway middleware to redact, mask or tokenize personal, health, financial and credential fields before any external call. | Build | Data and ML engineering | A seeded identifier is masked in the outbound payload |
| GDS15-T1-03 | **Contractual controls with providers:** Agree retention limits, no-training modes, regional pinning, subcontractor disclosure and audit rights before routing production traffic. | Buy | Procurement | Signed terms on file for every external model provider |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS15-T2-01 | **Prompt size limits and sensitive field gating:** Enforce hard token limits, and block or hold for review any prompt over the threshold or containing flagged field types. | Build | Data and ML engineering | An oversized test prompt is blocked |
| GDS15-T2-02 | **Internal and external routing separation:** Separate internal-only deployments from external calls, with tighter schemas, field allow-lists and data category limits on the external path. | Build | Data and ML engineering | A restricted data class cannot be sent on the external route |
| GDS15-T2-03 | **Privacy review of prompt templates:** Review every new prompt template and auto-context feature before deployment, justify each data element and make auto-append opt-in. | Build | Privacy and legal | Each production template has a review record |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS15-T3-01 | **Automated context scope auditing:** Audit outbound payloads, continuously or by sample, for fields beyond the template's approved scope. | Build | Data and ML engineering | A field added to a template without review is flagged |
| GDS15-T3-02 | **Scoped summaries as prompt input:** For high-sensitivity uses, replace raw records with field-scoped summaries generated inside the trusted environment before anything goes external. | Build | Data and ML engineering | External prompts for these uses contain no raw records |
| GDS15-T3-03 | **Provider subcontractor chain audit:** Audit the sub-processor chains of external providers periodically against their disclosure and residency commitments. | Both | Procurement | Audit record for each provider at the agreed interval |

## Known CVEs and exploits

None. This is a design and governance issue. Public discussion of GenAI privacy shows how over-sharing in prompts exposes data to third parties.

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| AI vendor breach exposing Notion AI chat transcripts | Incident | 11/09/2026 | An intrusion at an outside inference vendor exposed AI chat transcripts, mostly unattributable, from fewer than 1% of workspaces; users were told to rotate any credentials they had pasted into chats | https://www.notion.com/security/advisories/security-incident-involving-a-third-party-ai-vendor-nov9 |
| Inference provider data incidents on a model router | Incident | 11/22/2026 | A model router removed three inference providers and pulled 125 endpoints from zero-retention routing after findings that providers' data was compromised or their data policies were not upheld | https://openrouter.ai/blog/announcements/data-processing-incidents-on-inference-providers/ |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS03, GDS06, GDS14 |
| OWASP Top 10 for LLM Applications | LLM02:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR Art. 5 and 28 |

## References

1. OpenAI, "Privacy Policy" (rest of world), sections on sharing with third parties. https://openai.com/policies/row-privacy-policy
2. Private Internet Access, "ChatGPT and Privacy: Everything You Need to Know in 2025". https://www.privateinternetaccess.com/blog/chatgpt-privacy/
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1's references are a vendor privacy policy and a VPN provider's blog, and it records no specific incident. Stronger sources should be added.

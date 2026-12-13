# GDS03:2027 — Shadow AI & Unsanctioned Data Flows

> Employees and teams send sensitive data to AI tools adopted outside security and procurement review, where retention, training use, location and deletion are beyond the organization's control.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI03 |
| Data assets affected | Source data, Runtime data |
| Lifecycle stage | Inference, Downstream outputs |
| Property at risk | Confidentiality, Compliance |
| Loss types | Regulatory fines and penalties, Contractual penalties |
| Scope | Both |
| Owning roles | Security, Privacy and legal, Procurement |

## Why it matters

Staff paste customer records, pricing and source code into AI tools nobody approved. The organization has no contract, no record of what left and no way to have it deleted. If the vendor trains on the data, changes its terms or is breached, the data is exposed and the company still carries the legal responsibility.

## What to do first

1. Publish a short list of approved AI tools, and say plainly what must never be put into any other.
2. Give staff an approved AI tool good enough that they do not need a workaround.
3. Ask every software vendor you already use whether they have added AI features, and where that data goes.

## How it unfolds

Shadow AI is any AI capability adopted outside formal security and procurement governance. It takes five forms:

- **Consumer AI services:** public chatbots and coding or writing assistants, used with no contractual limits on retention or training.
- **AI embedded in third-party tools:** CRM plugins, email assistants and summarizers that create a relationship with an external model provider without the team realizing it.
- **Niche ML vendors:** domain tools built on open or hosted models, deployed in cloud regions chosen for cost, where deletion requests and access rights may fall under foreign law.
- **Ungoverned internal builds:** inference endpoints, fine-tuning pipelines or retrieval systems stood up in corporate cloud tenants without review.
- **AI added to procured applications:** existing software gains AI features and the governance function is never told.

In every form the same controls are missing: data lineage, contractual handling guarantees, data subject request handling, output monitoring and audit rights.

## Threat actors and preconditions

- **Employees and teams:** the trigger. No attacker is needed.
- **Vendors:** retain prompts for training, forward full transcripts to backend services, or change data handling after adoption.
- **External attackers:** breach a shadow AI provider and harvest prompts aggregated from many customers, or use unreviewed internal endpoints for lateral movement and data scraping.

Preconditions: unapproved tools reachable from corporate devices; no approved alternative; no visibility into AI-bound traffic.

## Scenarios

**1. A sales assistant nobody approved.** A sales team adopts an unsanctioned email-writing assistant that promises CRM integration. Staff paste full opportunity notes, pricing and personal data into it. Months later the vendor changes its terms, starts training on customer inputs and suffers a breach that exposes those conversations.

**2. An AI feature arrives in an existing tool.** An application the company has used for years adds an AI summarizer in a routine update. Customer notes begin flowing to an external model provider. The AI governance function is never informed, so the processing is missing from the data map and no transfer terms cover it.

## Impact

- **Confidentiality:** sensitive data spreads silently into unknown third-party systems
- **Compliance:** data mapping, lawful-basis tracking and data subject rights handling break down
- **Compliance:** customer data leaves the agreed regions or processors, breaching regulation and contracts
- **Compliance:** governance reports no longer reflect real data exposure

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Regulatory fines and penalties | Primary | Unlawful transfers and processing with no lawful basis or processor terms |
| Contractual penalties | Primary | Customer data sent outside the regions and processors agreed in contracts |
| Intellectual property loss | Secondary | Source code and internal designs absorbed into an external model or exposed in a vendor breach |
| Breach response costs | Secondary | Responding to a vendor breach with no record of what was sent |
| Privacy liability | Secondary | Claims from people whose data was exposed through the vendor |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS03-T1-01 | **Shadow AI policy:** Publish rules on allowed and prohibited AI tools, acceptable inputs, redaction and the consequences of non-compliance. | Build | Security | Policy published and staff acknowledgement recorded |
| GDS03-T1-02 | **Central AI service catalog:** Require registration and a security and privacy review before any AI tool is used. | Build | Security | Every AI tool found in use has a completed review in the catalog |
| GDS03-T1-03 | **Vendor contracts:** Hold approved AI vendors to terms on retention, training opt-out, cross-border transfer and incident notification. | Buy | Procurement | Signed terms on file for each approved vendor |
| GDS03-T1-04 | **DLP and CASB controls:** Detect and block uploads of sensitive data to unapproved AI endpoints. | Buy | Security | A test upload of marked data to an unapproved AI domain is blocked |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS03-T2-01 | **Governed enterprise alternatives:** Provide secure, logged, region-pinned AI tools so staff have less reason to use shadow ones. | Both | Security | Use of approved tools rises while blocked attempts fall |
| GDS03-T2-02 | **Data minimization at the boundary:** Send external models only the data the task needs, tokenized or anonymized where feasible. | Build | Data and ML engineering | Sampled outbound requests contain only necessary or tokenized fields |
| GDS03-T2-03 | **SaaS security maturity assessments:** Assess the whole stack hosting the model: cloud region, access controls, incident history and sub-processors. | Both | Procurement | Assessment on file for each approved AI vendor |
| GDS03-T2-04 | **Posture and endpoint monitoring:** Apply data security posture management and endpoint detection to internally hosted models adopted outside governance. | Buy | Security | An unregistered model host in a test deployment is detected |
| GDS03-T2-05 | **Client-side ephemeral tokenization (zero-server boundary):** Replace regulated identifiers with session-scoped surrogate tokens in volatile client memory before network serialization, and restore outputs locally without routing raw data or token mappings through an intermediate cloud proxy or vault. | Both | Security | Outbound network captures contain zero plaintext regulated identifiers; closing the client session leaves no persistent local or remote token map |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS03-T3-01 | **Continuous shadow AI discovery:** Run automated, ongoing discovery of unsanctioned AI use across endpoints, network egress and SaaS access logs. | Both | Security | Regular discovery report; new tools triaged within the agreed time |
| GDS03-T3-02 | **AI procurement integration:** Build AI security and privacy gates into procurement so AI features inside wider SaaS products are caught at onboarding. | Build | Procurement | Every onboarding and renewal record includes the AI review |

## Known CVEs and exploits

None. This is a governance and behaviour risk, seen repeatedly in public incidents where staff copied sensitive data into AI chatbots and copilots.

## Incidents and research

| Name | Type | Year | What it shows | Link |
|---|---|---|---|---|
| Samsung Electronics ChatGPT source-code and transcript leaks | Incident | 2023 | Engineers pasted proprietary semiconductor source code and internal meeting notes into a public chatbot within weeks of informal use, prompting an enterprise-wide ban on consumer GenAI tools | https://techcrunch.com/2023/05/02/samsung-bans-use-of-generative-ai-tools-like-chatgpt-after-april-internal-data-leak/ |
| Zero-Trust Data Sanitization (ZTDS) Internet-Draft | Research / Spec | 2026 | Defines a client-side, volatile-memory reversible tokenization boundary to prevent raw sensitive-entity egress without adding a cloud DLP sub-processor | https://datatracker.ietf.org/doc/draft-sibiryakov-ztds-protocol/ |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS07, GDS08, GDS15, GDS16 |
| OWASP Top 10 for LLM Applications | LLM02:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR Art. 28 and 44, Swiss revDSG |

## References

1. Palo Alto Networks, "What Is Shadow AI? How It Happens and What to Do About It". https://www.paloaltonetworks.ca/cyberpedia/what-is-shadow-ai
2. IBM, "Four Ways Your Organization Can Lower the Security Risk From Shadow AI". https://www.ibm.com/think/insights/security-risk-shadow-AI
3. SoSafe, "How leaders can govern Shadow AI". https://sosafe-awareness.com/blog/shadow-ai-risks-culture-safe-ai-use/
4. GDT, "Why you need to address Shadow AI, and how to get started". https://gdt.com/blog/why-you-need-to-address-shadow-ai-and-how-to-get-started/
5. BDO, "Shadow AI: The Next Generation of Shadow IT". No link given in v1.
6. TechCrunch, "Samsung bans use of generative AI tools like ChatGPT after April internal data leak", May 2023. https://techcrunch.com/2023/05/02/samsung-bans-use-of-generative-ai-tools-like-chatgpt-after-april-internal-data-leak/
7. I. Sibiryakov, "The Zero-Trust Data Sanitization (ZTDS) Protocol for Frontier Artificial Intelligence Ingestion", IETF Internet-Draft `draft-sibiryakov-ztds-protocol`, 2026. https://datatracker.ietf.org/doc/draft-sibiryakov-ztds-protocol/
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- Scenario 2 is new, built from v1's description of AI features added to procured applications.
- v1 records no specific public incident for this entry; one should be added.

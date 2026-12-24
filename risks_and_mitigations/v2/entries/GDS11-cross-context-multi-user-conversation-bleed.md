# GDS11:2027 — Cross-Context & Multi-User Conversation Bleed

> Session state, caches, agent memory or shared vector indexes let one user's or tenant's prompts, documents or context appear in another's conversation.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI11 |
| Data assets affected | Runtime data, Derived data, Agent state |
| Lifecycle stage | Retrieval (RAG), Tool use, Agent memory, Inference |
| Property at risk | Confidentiality |
| Loss types | Contractual penalties, Breach response costs, Privacy liability |
| Scope | Both |
| Owning roles | Data and ML engineering, Security |

## Why it matters

Assistants that remember, and platforms that serve many customers from shared infrastructure, can mix people's data up. One user asks a question and is shown another customer's document. Nothing was attacked; the separation simply was not enforced. For a software provider this breaks the basic promise that customers' data is kept apart.

## What to do first

1. Check that every search your assistant runs is limited to the asking user's own workspace or tenant.
2. Do not share cached answers or saved assistant memories between users.
3. Test regularly by asking, as one customer, for another customer's data.

## How it unfolds

LLM systems reuse conversation state, memory and compute across sessions, users and tenants. Isolation can fail at four layers:

- **Session and connector layer:** mishandled conversation IDs, or a connector object reused across clients, put one user's content into another's context.
- **Retrieval layer:** a shared vector store with soft filters, or a filter applied after ranking, returns fragments, metadata or paraphrases of another tenant's content.
- **Memory layer:** an agent keeps many users' histories in one store. Lookups match on meaning, not on whose history it is. Loss of source restrictions when an agent writes to memory is covered in GDS07.
- **Serving layer:** key-value and response caches shared across tenants for performance can expose fragments of earlier prompts or completions.

Unlike a conventional access control failure, the leak arrives inside a fluent answer, often paraphrased, with no error raised. It can go unnoticed. Many cases appear only under concurrent load, so single-user testing misses them.

## Threat actors and preconditions

- **Ordinary users:** receive another user's data without trying.
- **Context probers:** ask for the previous question or the last uploaded document, or guess session IDs that are predictable or weakly bound to identity.
- **Retrieval and memory attackers:** craft queries likely to match other users' content or stored memories.
- **Serving-layer attackers:** send carefully timed or structured requests to exploit shared caches.
- **Boundary testers:** switch roles or workspaces while permissions are being updated.

Preconditions: state shared across users or tenants, and a missing, late or client-side identity check. No privileged backend access is needed.

## Scenarios

**1. A shared index with no tenant filter.** A team assistant is backed by a single shared vector store. Developer A uploads design documents. Developer B, from a different project or customer, asks a question and is shown A's proprietary diagrams as part of the answer, because the retrieval filter had no tenant scoping.

**2. Asking the assistant what it remembers.** A health advice assistant promises each user a private history, but keeps every user's past questions in one memory store and does not filter by user when it looks for similar examples. An attacker with an ordinary account asks questions close to a chosen topic, and asks for the examples to be repeated in full. The assistant returns questions that other people had typed. Every request came from a valid user.

## Impact

- **Confidentiality:** proprietary or personal data is exposed laterally across users, teams or customers
- **Compliance:** contractual and multi-tenant isolation guarantees are breached
- **Confidentiality:** incidents are hard to reproduce, because only some prompts reveal cross-tenant data

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Contractual penalties | Primary | Breach of the isolation guarantees in customer contracts |
| Breach response costs | Primary | Working out which tenants saw what, across hard-to-reproduce events |
| Privacy liability | Primary | Personal data shown to other users |
| Intellectual property loss | Secondary | One customer's proprietary material shown to another |
| Regulatory fines and penalties | Secondary | Personal data disclosed through inadequate separation |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS11-T1-01 | **Tenant ID enforcement at all layers:** Enforce tenant and user identifiers consistently across conversation stores, vector databases, caches and prompt construction. | Build | Data and ML engineering | No store or cache accepts a request without a tenant identifier |
| GDS11-T1-02 | **Per-tenant retrieval scope:** Use dedicated indexes, or strict validated tenant filters applied at query time, and never return results without scope validation. | Build | Data and ML engineering | A cross-tenant test query returns nothing |
| GDS11-T1-03 | **Identity-bound sessions:** Use unpredictable session IDs bound to the authenticated user, and create a separate server and transport object for each client connection. | Build | Security | A session token cannot be replayed under another identity |
| GDS11-T1-04 | **Cross-tenant access logging:** Log every retrieval query with tenant scope, and record any query that touches another tenant's data even if later filtered. | Build | Security | A seeded cross-tenant touch appears in the audit log |
| GDS11-T1-05 | **User-scoped response caches:** Include tenant and user in every response cache key, and share an entry only when it contains no submitted or retrieved content. | Build | Data and ML engineering | Two users asking the same question about their own documents get separate cache entries |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS11-T2-01 | **Fine-grained authorization:** Apply attribute-based access control at retrieval, deciding at query time against each artifact's classification and ownership; in a shared channel, check everyone who will see the answer. | Build | Data and ML engineering | A user lacking a document's attribute cannot retrieve it within their own tenant |
| GDS11-T2-02 | **Redaction before context injection:** Classify and redact retrieved content to the requesting user's authorization level before it enters the context window. | Build | Data and ML engineering | Restricted fields are absent from the assembled context in a test |
| GDS11-T2-03 | **Automated bleed testing:** On every deployment, plant unique marker strings per tenant and check for them in other tenants' answers, under concurrent load and with cancelled and oversized requests. | Build | Security | No marker crosses tenants; a deliberately broken filter fails the suite |
| GDS11-T2-04 | **Tenant boundary incident playbooks:** Define detection, containment and notification steps for suspected cross-tenant exposure, including when regulators must be told. | Both | Security | Playbook exercised at least once a year |
| GDS11-T2-05 | **Owned memory records:** Have the application, not the model, stamp each memory with its user and tenant, keep memories private by default, and check the reader on every recall. | Build | Data and ML engineering | One user's memory is not recalled for another; unstamped writes are rejected |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS11-T3-01 | **Semantic response evaluation:** Analyze responses, continuously or by sample, for bleed that bypasses structural filters, including paraphrased content. | Build | Data and ML engineering | Seeded cross-tenant content is detected in sampled responses |
| GDS11-T3-02 | **Cache isolation in shared serving:** Partition key-value caches by tenant, and abort any request whose cache was not fully written; when buying hosted inference, get this confirmed by the provider. | Both | Data and ML engineering | Configuration or provider statement shows partitioning; an oversized request fails with an error |
| GDS11-T3-03 | **Red teaming for isolation:** Attack tenant boundaries, including by prompt injection, session enumeration and filter bypass. | Build | Security | Red-team report for each major release |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2025-6515 | oatpp-mcp | 10/20/2025 | The MCP endpoint returned an instance pointer as the session ID, which is neither unique nor cryptographically secure | https://nvd.nist.gov/vuln/detail/CVE-2025-6515 |
| CVE-2026-25536 | MCP TypeScript SDK | 02/04/2026 | Reusing one server and transport instance across client connections sent one client's response data to another | https://nvd.nist.gov/vuln/detail/CVE-2026-25536 |
| CVE-2026-137477 | vLLM | 11/26/2026 | Under async scheduling with pipeline parallelism, stale tokens from an earlier request in the same batch slot reached the model, exposing one user's context in another user's response | https://nvd.nist.gov/vuln/detail/CVE-2026-137477 |
| CVE-2026-125325 | pgEdge RAG Server | 11/10/2026 | A keyword index shared across concurrent requests let one query search a corpus filled under another request's filter, returning other tenants' documents | https://nvd.nist.gov/vuln/detail/CVE-2026-125325 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| ChatGPT conversation title exposure | Incident | 03/24/2023 | A shared cache bug showed users other users' conversation titles and, for some subscribers, billing details | https://openai.com/index/march-20-chatgpt-outage/ |
| Asana MCP server exposure | Incident | 06/18/2025 | A logic flaw could have shown one organization's data to users in others; about 1,000 customers were affected, with no confirmation that data was viewed | https://www.bleepingcomputer.com/news/security/asana-warns-mcp-ai-feature-exposed-customer-data-to-other-orgs/ |
| Cloudflare Workers AI key-value cache exposure | Incident | 10/26/2026 | Within two weeks, 155 responses to very long prompts contained data from other customers' requests, after a cache size mismatch met a serving engine bug | https://blog.cloudflare.com/kv-cache-exposure-remediation/ |
| Prompt leakage through cache sharing | Research | 02/24/2025 | Shared key-value caches in multi-tenant serving leak prompts through a side channel | https://www.ndss-symposium.org/ndss-paper/i-know-what-you-asked-prompt-leakage-via-kv-cache-sharing-in-multi-tenant-llm-serving/ |
| Memory extraction from agents (MEXTRA) | Research | 02/17/2025 | An attacker who can only send questions can pull stored private user queries out of an agent's memory | https://arxiv.org/abs/2502.13172 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS06, GDS07, GDS13, GDS14, GDS15 |
| OWASP Top 10 for LLM Applications | LLM02:2026, LLM09:2026 |
| OWASP Top 10 for Agentic Applications | ASI03, ASI06 |
| Regulations and standards | GDPR Art. 5, 32 and 33 |

## References

1. OpenAI, "March 20 ChatGPT outage: Here's what happened", 2023. https://openai.com/index/march-20-chatgpt-outage/
2. BleepingComputer, "Asana warns MCP AI feature exposed customer data to other orgs", 2025. https://www.bleepingcomputer.com/news/security/asana-warns-mcp-ai-feature-exposed-customer-data-to-other-orgs/
3. K. Flansburg, M. Chen, Cloudflare, "Cross-request KV cache exposure in the GLM-5.3 Workers AI model, and our remediation with SGLang", 2026. https://blog.cloudflare.com/kv-cache-exposure-remediation/
4. G. Wu et al., "I Know What You Asked: Prompt Leakage via KV-Cache Sharing in Multi-Tenant LLM Serving", NDSS, 2025. https://www.ndss-symposium.org/ndss-paper/i-know-what-you-asked-prompt-leakage-via-kv-cache-sharing-in-multi-tenant-llm-serving/
5. B. Wang et al., "Unveiling Privacy Risks in LLM Agent Memory", 2025. https://arxiv.org/abs/2502.13172
6. J. Cheong, M. Hwang, E. Kim, B. Lee, "KVGuard: A KV Cache Safety Checker for LLM Serving Systems", 2026. https://arxiv.org/abs/2611.06138
7. MCP TypeScript SDK maintainers, "Sharing server/transport instances can leak cross-client response data" (GHSA-345p-7cg4-v4c7), 2026. https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-345p-7cg4-v4c7

---

## Conversion notes (delete before publishing)

- All four CVEs were checked against their CVE records on 12/24/2026, including the publication dates.
- Privacy liability is raised to Primary, following the "typical entries" column of the loss type menu. Reputational harm is removed, following the overview's caution. Both need an insurance reviewer's agreement.
- The shared-channel check in T2-01 is practitioner judgment; no public incident is cited for it.
- Scenario 2 is a composite based on the MEXTRA research, not a reported incident.

**Content moved out of this entry**

| Content | Reason | Suggested home |
|---|---|---|
| Memory injection research (NeurIPS 2025) and INJECMEM reference | They show poisoning of memory, not bleed between users | GDS04 |
| KV cache bug study (KVGuard) table row | Five-row limit; the production incident it describes now has its own row. Kept as a reference | None needed |
| Giskard blog reference | Vendor blog, replaced by primary sources | None needed |

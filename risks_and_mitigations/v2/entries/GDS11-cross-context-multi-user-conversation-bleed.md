# GDS11:2027 — Cross-Context & Multi-User Conversation Bleed

> Session state, caches or shared vector indexes let one user's or tenant's prompts, documents or context appear in another's conversation.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI11 |
| Data assets affected | Runtime data, Derived data, Agent state |
| Lifecycle stage | Retrieval (RAG), Agent memory, Inference |
| Property at risk | Confidentiality |
| Loss types | Contractual penalties, Breach response costs |
| Scope | Build |
| Owning roles | Data and ML engineering, Security |

## Why it matters

Assistants that remember, and platforms that serve many customers from shared infrastructure, can mix people's data up. One user asks a question and is shown another customer's document. Nothing was attacked; the separation simply was not enforced. For a software provider this breaks the basic promise that customers' data is kept apart.

## What to do first

1. Check that every search your assistant runs is limited to the asking user's own workspace or tenant.
2. Do not reuse cached answers across users.
3. Test regularly by asking, as one customer, for another customer's data.

## How it unfolds

LLM systems reuse conversation state and shared memory across sessions, tenants and users to create persistent assistants. Isolation can fail at three layers:

- **Session layer:** mishandled conversation IDs or session bugs put one user's content into another's context. In March 2023 a shared cache bug exposed ChatGPT users' conversation titles to others.
- **Retrieval layer:** a shared vector store with soft filters, or a filter applied after ranking, returns fragments, metadata or paraphrases of another tenant's content.
- **Serving layer:** key-value and response caches shared across tenants for performance can expose fragments of earlier prompts or completions.

## Threat actors and preconditions

- **Ordinary users:** receive another user's data without trying.
- **Context probers:** ask for the previous question or the last uploaded document, or attempt session fixation and enumeration where IDs are predictable or weakly bound to identity.
- **Retrieval attackers:** craft queries likely to collide semantically with other tenants' content.
- **Serving-layer attackers:** send carefully timed or structured requests to exploit shared caches.
- **Boundary testers:** switch roles or workspaces and exploit race conditions during permission updates, automating rare edge cases.

No privileged backend access is needed.

## Scenarios

**1. A shared index with no tenant filter.** A team assistant is backed by a single shared vector store. Developer A uploads design documents. Developer B, from a different project or customer, asks a question and is shown A's proprietary diagrams as part of the answer, because the retrieval filter had no tenant scoping.

## Impact

- **Confidentiality:** proprietary or personal data is exposed laterally across users, teams or customers
- **Compliance:** contractual and multi-tenant isolation guarantees are breached
- **Confidentiality:** incidents are hard to reproduce, because only some prompts reveal cross-tenant data

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Contractual penalties | Primary | Breach of the isolation guarantees in customer contracts |
| Breach response costs | Primary | Working out which tenants saw what, across hard-to-reproduce events |
| Privacy liability | Secondary | Personal data shown to other users |
| Intellectual property loss | Secondary | One customer's proprietary material shown to another |
| Reputational harm | Secondary | Loss of customer trust in a multi-tenant service |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS11-T1-01 | **Tenant ID enforcement at all layers:** Enforce tenant and user identifiers consistently across conversation stores, vector databases, caches and prompt construction. | Build | Data and ML engineering | No store or cache accepts a request without a tenant identifier |
| GDS11-T1-02 | **Per-tenant retrieval scope:** Use dedicated indexes, or strict validated tenant filters applied at query time, and never return results without scope validation. | Build | Data and ML engineering | A cross-tenant test query returns nothing |
| GDS11-T1-03 | **Identity-bound sessions:** Bind session IDs cryptographically to the authenticated user, and do not reuse caches across users for responses with submitted or retrieved content. | Build | Security | A session token cannot be replayed under another identity |
| GDS11-T1-04 | **Cross-tenant access logging:** Log every retrieval query with tenant scope, and record any query that touches another tenant's data even if later filtered. | Build | Security | A seeded cross-tenant touch appears in the audit log |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS11-T2-01 | **Fine-grained authorization:** Apply attribute-based access control at retrieval, deciding at query time against the classification and ownership of each artifact. | Build | Data and ML engineering | A user lacking a document's attribute cannot retrieve it within their own tenant |
| GDS11-T2-02 | **Redaction before context injection:** Classify and redact retrieved content to the requesting user's authorization level before it enters the context window. | Build | Data and ML engineering | Restricted fields are absent from the assembled context in a test |
| GDS11-T2-03 | **Automated bleed testing:** Run a test suite on every deployment that tries to reach another tenant's index, inject cross-tenant context and exploit session weaknesses. | Build | Security | The suite passes on every deployment |
| GDS11-T2-04 | **Tenant boundary incident playbooks:** Define detection, containment and notification steps for suspected cross-tenant exposure, including when regulators must be told. | Build | Security | Playbook exercised at least once a year |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS11-T3-01 | **Semantic response evaluation:** Analyze responses, continuously or by sample, for bleed that bypasses structural filters, including paraphrased content. | Build | Data and ML engineering | Seeded cross-tenant content is detected in sampled responses |
| GDS11-T3-02 | **Cache isolation in shared serving:** Partition key-value caches at the serving layer where inference infrastructure is shared across tenants. | Build | Data and ML engineering | Serving configuration shows per-tenant cache partitioning |
| GDS11-T3-03 | **Red teaming for isolation:** Test tenant boundaries adversarially, including prompt injection to extract cross-tenant context, session enumeration and filter bypass. | Build | Security | Red-team report for each major release |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2025-6515 | oatpp-mcp | 10/20/2025 | The MCP endpoint returned an instance pointer as the session ID, which is neither unique nor cryptographically secure | https://nvd.nist.gov/vuln/detail/CVE-2025-6515 |
| CVE-2026-137477 | vLLM | 11/26/2026 | Under async scheduling with pipeline parallelism, stale tokens from an earlier request in the same batch slot reached the model, exposing one user's context in another user's response | https://nvd.nist.gov/vuln/detail/CVE-2026-137477 |
| CVE-2026-125325 | pgEdge RAG Server | 11/10/2026 | A keyword index shared across concurrent requests let one query search a corpus filled under another request's filter, returning other tenants' documents | https://nvd.nist.gov/vuln/detail/CVE-2026-125325 |
| CVE-2026-133853 | FlowIntel | 11/20/2026 | The chatbot shared one MCP session and a process-wide API key across users, so a tool call could run with another user's identity and read their data | https://nvd.nist.gov/vuln/detail/CVE-2026-133853 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| ChatGPT conversation title exposure | Incident | 03/24/2023 | A shared cache bug showed users' conversation titles to other users | https://openai.com/index/march-20-chatgpt-outage/ |
| Prompt leakage through cache sharing | Research | 02/24/2025 | Shared key-value caches in multi-tenant serving leak prompts through a side channel | https://www.ndss-symposium.org/ndss-paper/i-know-what-you-asked-prompt-leakage-via-kv-cache-sharing-in-multi-tenant-llm-serving/ |
| Memory injection attacks on agents | Research | 12/02/2025 | Agent memory can be manipulated through query-only interaction | https://neurips.cc/virtual/2025/loc/san-diego/poster/118152 |
| KV cache management bugs in LLM serving | Research | 11/04/2026 | An analysis of 67 KV cache bugs in three serving engines found failures that silently leak one user's prompts and outputs to another, including one in a production service | https://arxiv.org/abs/2611.06138 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS13, GDS14, GDS15 |
| OWASP Top 10 for LLM Applications | LLM02:2026, LLM09:2026 |
| OWASP Top 10 for Agentic Applications | ASI06 |
| Regulations and standards | None specific |

## References

1. OpenAI, "March 20 ChatGPT outage: Here's what happened", 2023. https://openai.com/index/march-20-chatgpt-outage/
2. Giskard, "Cross Session Leak: when your AI assistant becomes a data breach". https://www.giskard.ai/knowledge/cross-session-leak-when-your-ai-assistant-becomes-a-data-breach
3. NDSS 2025, "I Know What You Asked: Prompt Leakage via KV-Cache Sharing in Multi-Tenant LLM Serving". https://www.ndss-symposium.org/ndss-paper/i-know-what-you-asked-prompt-leakage-via-kv-cache-sharing-in-multi-tenant-llm-serving/
4. NeurIPS 2025, "Memory Injection Attacks on LLM Agents via Query-Only Interaction". https://neurips.cc/virtual/2025/loc/san-diego/poster/118152
5. "INJECMEM: Memory Injection Attack on LLM Agent Memory Systems". https://openreview.net/pdf?id=QVX6hcJ2um
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1's mitigation list contains an unresolved editorial comment asking whether fine-grained authorization should be named. It is, as control T2-01.

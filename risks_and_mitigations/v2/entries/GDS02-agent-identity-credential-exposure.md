# GDS02:2027 — Agent Identity & Credential Exposure

> Agents and their sub-agents hold over-scoped, long-lived or shared credentials, so compromising any one component opens datasets, vector stores, prompts and model registries.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI02 |
| Data assets affected | Agent state, Source data, Derived data, Model artifacts |
| Lifecycle stage | Tool use, Agent memory, Retrieval (RAG) |
| Property at risk | Confidentiality, Integrity |
| Loss types | Breach response costs, Intellectual property loss |
| Scope | Both |
| Owning roles | Security, Data and ML engineering |

## Why it matters

AI agents act with real credentials. They often inherit a person's full access and pass it to every sub-agent and tool, where it stays valid long after the task ends. Whoever tricks or compromises one agent gets everything that credential can reach, and most organizations cannot list the agent credentials they have.

## What to do first

1. List every API key, token and service account your AI agents use, and who owns each.
2. Stop passing employees' own access tokens to agents; give each agent its own, limited to the task.
3. Move secrets into a vault with short expiry, and keep them out of prompts and logs.

## How it unfolds

Agent pipelines create non-human identities faster than anyone governs them: service accounts, API keys, OAuth tokens and tool credentials spread across orchestration layers.

- **Consent mismatch:** three-legged OAuth assumes a person approving a bounded scope at a known moment. With an autonomous agent the person is gone, but the scope remains.
- **Inheritance:** an agent receives its operator's full token, then passes it unchanged to sub-agents, tool calls and memory retrievals.
- **Sharing:** in multi-agent systems, agents share one credential, so there is no identity boundary between them.
- **Sprawl:** long-lived, broad credentials stay attached to agents whose task has changed, and are hard to audit and slow to revoke.
- **Delegation without the user:** an agent that acts for a person often calls other systems with its own identity. Those systems then check the agent's access, not the person's. The person can get any data the agent can reach, with no attacker involved.

## Threat actors and preconditions

- **Opportunistic attackers:** compromise any one integration point (a sub-agent, a tool endpoint, a retrieved document carrying a prompt injection) and inherit its credentials.
- **Credential hunters:** scan for keys and tokens in prompts, logs and memory, or intercept them on unencrypted internal traffic.
- **Lateral movers:** use shared credentials to cross agent boundaries without tripping identity-based detection, or steer an agent into using scopes that were granted but never needed.
- **Insiders with normal access:** an agent fetches data for an employee using its own, broader access. Nothing is compromised.

Preconditions: inherited or shared tokens; no per-agent identity; scopes granted speculatively; no inventory of agent credentials; agents acting for a person under their own identity.

## Scenarios

**1. A sub-agent inherits the keys.** An orchestration agent is given a developer's OAuth token to reach a document retrieval tool. The token has read and write scope across the whole data tier. A sub-agent spawned mid-workflow inherits it without re-scoping. An attacker compromises the sub-agent through a prompt injection in a retrieved document, downloads vector store snapshots and reconstructs sensitive content from the embeddings before the token's manual rotation comes round.

**2. The copilot answers what the analyst cannot see.** A finance copilot queries the data warehouse with one service account. That account can read every table. An analyst without payroll access asks for a headcount cost summary. The copilot reads the payroll table with its own identity. The warehouse sees only the service account, so it allows the query. The analyst gets salary data they could never query directly. Nothing was attacked, and the audit log names the service account, not the analyst.

## Impact

- **Confidentiality:** training datasets, embeddings and system prompts are exfiltrated, and users receive data beyond their own access through an agent
- **Integrity:** the attacker acts in connected systems under a legitimate identity
- **Compliance:** breach obligations are triggered, and actions cannot be attributed to a specific agent or to the person it acted for
- **Availability:** emergency rotation across an incomplete credential inventory disrupts pipelines

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Breach response costs | Primary | Investigation and rotation across a credential inventory that may not be fully known |
| Intellectual property loss | Primary | Datasets, embeddings, system prompts and models copied out |
| Privacy liability | Secondary | Personal data in the exposed stores |
| Fraud and extortion | Secondary | Stolen credentials used to act in connected systems or held for ransom |
| Business interruption | Secondary | Pipelines paused while credentials are revoked and reissued |
| Reputational harm | Secondary | Reconstructed data surfaces publicly |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS02-T1-01 | **Least-privilege access:** Apply fine-grained role or attribute-based access, short-lived tokens, mutual TLS and just-in-time access to every agent. | Both | Security | No agent credential exceeds its task scope or the agreed lifetime |
| GDS02-T1-02 | **Secret hygiene:** Keep all credentials in a vault with enforced rotation, and out of prompts, memory and logs. | Both | Security | Secret scan of prompts, logs and repositories finds no credentials |
| GDS02-T1-03 | **Access logging:** Keep immutable logs of every agent-driven data access. | Both | Security | A sampled agent action can be traced to a log entry with its identity |
| GDS02-T1-04 | **Authenticated agent endpoints:** Require authentication and origin checks on every agent server, tool server and LLM proxy that holds credentials, and never take a user's identity from a client-supplied header. | Build | Security | An unauthenticated, cross-origin or spoofed-identity request is rejected |
| GDS02-T1-05 | **Retention set by inquiry, not by identity:** Retain access records for the period regulators and contracts require, independent of the agent's lifetime. | Both | Privacy and legal | Records retrievable for an agent destroyed last quarter |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS02-T2-01 | **Task-scoped credentials:** Replace inherited operator tokens with credentials issued at task start, limited to the task and expiring when it ends. | Both | Data and ML engineering | No human operator token appears in any agent or sub-agent configuration |
| GDS02-T2-02 | **Non-human identity inventory:** Continuously discover and track every agent credential, including those of dynamically spawned sub-agents. | Build | Security | Inventory matches the credentials found by an independent scan |
| GDS02-T2-03 | **Anomaly detection:** Alert on unusual retrieval volumes, cross-tier access and tool calls that do not fit the agent's declared task. | Build | Security | A simulated scraping run by an agent identity raises an alert |
| GDS02-T2-04 | **Memory and retrieval isolation:** Bound agent memory and retrieval scope per agent and per task, with logged authorization for any cross-agent access. | Build | Data and ML engineering | One agent cannot read another agent's memory in a test |
| GDS02-T2-05 | **User-bound delegation:** When an agent acts for a person, pass the person's identity to each downstream call (for example with OAuth 2.0 Token Exchange), and allow only what both the person and the agent may access. | Build | Security | A request made through the agent for a user without access to a dataset is denied, even though the agent itself has access |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS02-T3-01 | **Agent identity infrastructure:** Give every agent, including ephemeral ones, its own PKI-backed identity and require signed requests. | Both | Security | Every request in a sampled trace carries a valid per-agent signature |
| GDS02-T3-02 | **Machine-to-machine identity:** For tasks with no human behind them, use client credentials or workload identity federation that limit scope at issuance; for tasks done for a person, use delegated tokens that name both the person and the agent. | Both | Data and ML engineering | No autonomous flow uses a person's grant, and no flow done for a person uses the agent's identity alone |
| GDS02-T3-03 | **Coverage testing across invocation paths:** Test that logging covers every path to the data, including prompt variations that change how a tool is invoked. | Build | Security | A varied request produces the same access record as the standard one |
| GDS02-T3-04 | **Fail closed on unrecordable access:** Refuse a data operation that cannot be recorded rather than performing it unrecorded. | Build | Data and ML engineering | With the log sink down, a test access is refused |
| GDS02-T3-05 | **Reconstruction drill:** Periodically answer, from the records alone, which agents reached a randomly chosen record, under whose authority and when. | Build | Security | Answered without querying live identity state |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2026-77776 | Headroom LLM proxy | 08/21/2026 | The proxy took the memory owner from a client-supplied user ID header, so any caller could read or write another user's stored memory | https://nvd.nist.gov/vuln/detail/CVE-2026-77776 |
| CVE-2026-71416 | Headroom LLM proxy | 09/11/2026 | The proxy did not check the origin of WebSocket requests, so any web page could send LLM requests with its stored API key | https://nvd.nist.gov/vuln/detail/CVE-2026-71416 |
| CVE-2026-130796 | Flowise | 11/17/2026 | A public chatflow endpoint returned the MCP server bearer token, letting unauthenticated callers invoke the owner's chatflows and spend its model quota | https://nvd.nist.gov/vuln/detail/CVE-2026-130796 |
| CVE-2026-123272 | mcp-go | 11/05/2026 | The OAuth client accepted a resource indicator declared by a malicious MCP server, so the authorization server minted tokens the attacker could replay against a different MCP server | https://nvd.nist.gov/vuln/detail/CVE-2026-123272 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Hugging Face Spaces secrets exposure | Incident | 05/31/2024 | Leaked platform tokens opened paths into AI data stores | https://huggingface.co/blog/space-secrets-disclosure |
| Microsoft 365 Copilot audit-log omission | Incident | 08/19/2025 | A researcher showed Copilot summarizing a file without writing a file-access record, and reported a vendor fix with no CVE and no customer notice. The same gap was disclosed about a year earlier and not fixed then | https://pistachioapp.com/blog/copilot-broke-your-audit-log |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS04, GDS06, GDS12, GDS13 |
| OWASP Top 10 for LLM Applications | LLM03:2026 |
| OWASP Top 10 for Agentic Applications | ASI03 |
| Regulations and standards | None specific |

## References

1. VulnCheck, "Headroom proxy treats the client-supplied x-headroom-user-id header as an authenticated identity", 2026. https://www.vulncheck.com/advisories/headroom-proxy-treats-the-client-supplied-x-headroom-user-id-header-as-an-authenticated-identity
2. OWASP GenAI Security Project, "Top 10 for Agentic Applications 2026: ASI03 Identity and Privilege Abuse", 2026. https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/
3. IETF, "OAuth 2.0 Token Exchange" (RFC 8693), 2020. https://www.rfc-editor.org/rfc/rfc8693
4. Model Context Protocol, "Authorization", 2026. https://modelcontextprotocol.io/specification/draft/basic/authorization
---

## Conversion notes (delete before publishing)

- CVEs were checked against their records in #130. The Hugging Face Spaces incident is now linked.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.

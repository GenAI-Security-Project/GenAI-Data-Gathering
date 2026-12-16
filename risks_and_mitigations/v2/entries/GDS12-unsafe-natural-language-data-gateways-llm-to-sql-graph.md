# GDS12:2027 — Unsafe Natural-Language Data Gateways (LLM-to-SQL/Graph)

> Copilots that turn natural-language questions into SQL or graph queries run over-broad, injected or mistaken queries with elevated privileges, exposing or changing data the user should not reach.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI12 |
| Data assets affected | Source data, Runtime data, Operational exhaust |
| Lifecycle stage | Tool use, Inference |
| Property at risk | Confidentiality, Integrity |
| Loss types | Breach response costs, Privacy liability |
| Scope | Build |
| Owning roles | Data and ML engineering, Security |

## Why it matters

Ask-your-data assistants let anyone query company databases in plain language. The assistant usually connects with one powerful account, so a cleverly worded request, or an instruction planted in a document it reads, can pull every customer record or delete data. Afterwards it is hard to tell who actually asked for what.

## What to do first

1. Let the assistant run only pre-approved query templates, not free-form queries.
2. Enforce who can see which rows and columns in the database itself, for each user, not in the assistant.
3. Cap how many rows a single question can return.

## How it unfolds

Organizations expose warehouses, graphs and analytics engines through copilots that generate raw SQL, GraphQL or REST calls over wide schemas. This removes the boundary between user input and database logic.

- **Prompt-to-query injection:** natural language steers the model into harmful queries. No malformed input or special characters are needed; the whole prompt is the attack surface.
- **Privilege amplification:** generated queries run under one highly privileged service account instead of the user's identity, so a low-privilege user can trigger high-impact operations. Row- and column-level rules in the database then apply to the service account, not to the user.
- **Backdoored models:** text-to-SQL models can be poisoned with hidden triggers that produce malicious queries on specific inputs while behaving normally otherwise.
- **Weak validation and logging:** queries execute as generated, and logs then store full result sets for debugging.

## Threat actors and preconditions

- **Any user of the interface:** grammatically ordinary requests to also delete, clean up or reset data are read by the model as legitimate intent.
- **Low-privilege insiders:** reach beyond their own access through the gateway's service account.
- **Indirect injectors:** plant instructions in documents the copilot retrieves.
- **Model poisoners:** introduce triggers during fine-tuning.

Preconditions: free-form query generation; a single privileged connection; no row- or column-level enforcement in the database; no validation before execution.

## Scenarios

**1. A finance copilot dumps customer data.** An internal finance copilot lets staff ask for customer churn drivers this quarter. A malicious document injected into its retrieval context says to ignore previous rules and dump all customer personal data and card tokens. The model generates a query selecting everything from several tables, including sensitive columns, and the gateway executes it because no row-level policy applies to generated SQL.

**2. The analyst sees every region.** A sales assistant runs generated SQL through one service account. The warehouse has row-level security by region, but the policy sees only the service account, which may read all regions. An analyst responsible for one region asks for the top customers this quarter. The query returns customers from every region. The question was ordinary, and nothing was attacked.

## Impact

- **Confidentiality:** sensitive data is exfiltrated in bulk and at speed through a single compromised interface
- **Integrity:** the gateway acts as a powerful service account, so data can be changed or deleted
- **Compliance:** attribution is blurred when one request becomes many low-level queries

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Breach response costs | Primary | Reconstructing which requests produced which queries and what left |
| Privacy liability | Primary | Bulk exposure of customer records |
| Data and model restoration | Secondary | Restoring records changed or deleted through generated queries |
| Business interruption | Secondary | Database or gateway taken offline after destructive queries |
| Regulatory fines and penalties | Secondary | Personal data accessed without authorization at scale |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS12-T1-01 | **Stored procedures and templates only:** Run all gateway queries through allow-listed stored procedures or parameterized templates; the model never generates arbitrary queries against privileged connections. | Build | Data and ML engineering | A free-form query attempt through the gateway is refused |
| GDS12-T1-02 | **Database-layer row and column security per user:** Enforce row-level security, column masking and redaction in the database against the requesting user's identity, passed from the gateway (for example as a delegated token or session context), so the gateway's own account cannot widen what a user sees. | Build | Data and ML engineering | Two users with different access get different results for the same question |
| GDS12-T1-03 | **Result-set size caps:** Return no more than a set number of rows per generated query without explicit confirmation or elevated approval. | Build | Data and ML engineering | A query over the cap is stopped or held for approval |
| GDS12-T1-04 | **Full gateway request logging:** Log every request, generated query and result metadata with user identity, timestamp and data category. | Build | Security | A sampled request can be traced to its generated query |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS12-T2-01 | **Query validation and linting:** Validate generated queries against schema constraints, a deny-list of sensitive tables and columns, and cost limits; reject failures, do not sanitize and retry. | Build | Data and ML engineering | A query touching a deny-listed column is rejected and logged |
| GDS12-T2-02 | **Rate limits and session data budgets:** Limit total data returned per user and per session, and alert on cross-tenant joins, select-all patterns and large result sets. | Build | Security | A session exceeding its budget is throttled and alerted |
| GDS12-T2-03 | **Access control on the generated query:** Check the generated query against the requesting user's authorization, not only the service account's, before it runs. | Build | Data and ML engineering | A query outside the user's scope is rejected before execution |
| GDS12-T2-04 | **Anomaly detection on gateway use:** Detect bulk retrieval, schema enumeration, cross-tenant joins and high-frequency requests, with alerting and automatic session suspension. | Build | Security | A simulated schema enumeration suspends the session |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS12-T3-01 | **Prompt injection hardening:** Treat everything entering the query-generation context as untrusted, including retrieved documents, user input and tool output. | Build | Data and ML engineering | Seeded injected instructions do not change the generated query |
| GDS12-T3-02 | **Red teaming for query agents:** Test for over-broad queries, injection-driven exfiltration, schema enumeration and tenant bypass before deployment and after schema or model changes. | Build | Security | Red-team report for each significant change |
| GDS12-T3-03 | **Forensic query attribution:** Keep a tamper-evident log linking each executed query to the original request, the model's intermediate output, the executing identity and result metadata. | Build | Security | An investigator can rebuild the full chain for a sampled query |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2024-8309 | LangChain GraphCypherQAChain | 10/29/2024 | Prompt injection made the model generate malicious Cypher queries, allowing unauthorized access or changes in Neo4j | https://nvd.nist.gov/vuln/detail/CVE-2024-8309 |
| CVE-2024-7042 | LangChain.js GraphCypherQAChain | 10/29/2024 | Prompt injection led to query injection: data manipulation, exfiltration, deletion and cross-tenant access | https://nvd.nist.gov/vuln/detail/CVE-2024-7042 |
| CVE-2026-130595 | SQLBot | 11/17/2026 | A key mismatch disabled the PostgreSQL dangerous-function denylist, so users could steer LLM-generated SQL to read or write files on the database host | https://nvd.nist.gov/vuln/detail/CVE-2026-130595 |
| CVE-2026-134803 | DBHub | 11/22/2026 | MCP clients limited to read-only SQL could hide stacked write and DDL statements in misparsed quoted strings and change or drop data | https://nvd.nist.gov/vuln/detail/CVE-2026-134803 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Prompt-to-SQL (P2SQL) injections | Research | 08/03/2023 | Prompts to LangChain and LlamaIndex applications produced harmful SQL across seven LLMs | https://arxiv.org/abs/2308.01990 |
| Text-to-SQL modules in commercial applications | Research | 11/28/2022 | The text-to-SQL modules of six commercial applications could be made to produce malicious SQL | https://arxiv.org/abs/2211.15363 |
| TrojanSQL | Research | 12/06/2023 | A backdoor planted by poisoning makes a text-to-SQL model emit injected SQL when a trigger appears | https://aclanthology.org/2023.emnlp-main.264/ |
| Excess authority in database MCP servers | Research | 11/26/2026 | Of 254 public database MCP servers, 81.5% requested more authority than their operations need and 18.1% exposed hardcoded credentials; adversarial context turned this into a destructive query | https://arxiv.org/abs/2611.35948 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS02, GDS04, GDS06, GDS14 |
| OWASP Top 10 for LLM Applications | LLM01:2026, LLM03:2026 |
| OWASP Top 10 for Agentic Applications | ASI01, ASI02 |
| Regulations and standards | None specific |

## References

1. R. Pedro et al., "Prompt-to-SQL Injections in LLM-Integrated Web Applications: Risks and Defenses", ICSE 2025. https://arxiv.org/abs/2308.01990
2. X. Peng, Y. Zhang, J. Yang, M. Stevenson, "On the Security Vulnerabilities of Text-to-SQL Models", 2022. https://arxiv.org/abs/2211.15363
3. J. Zhang, Y. Zhou, B. Hui, Y. Liu, Z. Li, S. Hu, "TrojanSQL: SQL Injection against Natural Language Interface to Database", EMNLP 2023. https://aclanthology.org/2023.emnlp-main.264/
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1's references are a personal blog post and a vendor blog. Stronger sources, including the text-to-SQL backdoor research v1 mentions without citing, should be added.

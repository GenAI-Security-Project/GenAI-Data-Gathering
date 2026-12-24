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

1. Connect the assistant with a read-only database account that can reach only the tables it needs.
2. Enforce who can see which rows and columns in the database itself, for each user, not in the assistant.
3. Use pre-approved queries where you can, and cap how many rows any question can return.

## How it unfolds

Organizations expose warehouses, graphs and analytics engines through copilots that generate SQL, Cypher, GraphQL or REST calls over wide schemas. This removes the boundary between user input and database logic. Parameterized queries stop classic SQL injection because the query is fixed; here the model writes the query itself.

- **Prompt-to-query injection:** natural language steers the model into harmful queries. No special characters are needed.
- **Privilege amplification:** generated queries run under one highly privileged service account instead of the user's identity. Row- and column-level rules then apply to the service account, not to the user.
- **Rules kept in the wrong place:** access policy written into the prompt is not reliably followed, and read-only checks in the gateway fail when they parse a query differently from the database.
- **Backdoored models:** poisoned text-to-SQL models produce malicious queries on hidden triggers while behaving normally otherwise.
- **Results that outlive the check:** answers kept in logs, caches or agent memory are later read without the database's rules (GDS07, GDS14).

## Threat actors and preconditions

- **Any user of the interface:** ordinary requests to also delete, clean up or reset data are read by the model as legitimate intent.
- **Low-privilege insiders:** reach beyond their own access through the gateway's service account.
- **Indirect injectors:** plant instructions in documents or database records the copilot reads.
- **Model poisoners:** introduce triggers during fine-tuning.

Preconditions: free-form query generation; a single privileged connection; no per-user enforcement in the database; no validation before execution.

## Scenarios

**1. A support ticket reads a private table.** A customer files a support ticket containing hidden instructions. A developer later asks a coding assistant, connected to the database through a service role that bypasses row-level security, to show open tickets. The assistant reads the ticket, follows the instructions, queries a table of access tokens and writes the contents back into the ticket, where the customer reads them. Researchers demonstrated this in 2025 using dummy data.

**2. The analyst sees every region.** A sales assistant runs generated SQL through one service account. The warehouse has row-level security by region, but the policy sees only the service account, which may read all regions. An analyst responsible for one region asks for the top customers this quarter. The query returns customers from every region. Nothing was attacked.

## Impact

- **Confidentiality:** sensitive data is exfiltrated in bulk and at speed through a single interface
- **Integrity:** data can be changed or deleted with the service account's privileges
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
| GDS12-T1-01 | **Read-only, least-privilege connection:** Give the gateway its own database account with no write, schema-change, file or administrative rights, limited to approved tables and views. | Build | Data and ML engineering | Write, schema-change and file statements on the gateway's connection fail in the database |
| GDS12-T1-02 | **Database-layer row and column security per user:** Enforce row-level security and column masking in the database against the requesting user's identity, passed from the gateway as a delegated token or session context the model cannot set. | Build | Data and ML engineering | Two users get different results for the same question, through views as well as tables, and a query that changes the session context gains no rows |
| GDS12-T1-03 | **Approved queries first:** Answer through allow-listed procedures, parameterized templates or governed metric definitions, and allow free-form queries only where T1-01 and T1-02 are in place. | Build | Data and ML engineering | A free-form query on any other connection is refused |
| GDS12-T1-04 | **Result-set size caps:** Return no more than a set number of rows per query without elevated approval. | Build | Data and ML engineering | A query over the cap is stopped or held for approval |
| GDS12-T1-05 | **Gateway request logging:** Log every request, generated query and result metadata, not result rows, with user identity and timestamp. | Build | Security | A sampled request can be traced to its query; no result rows are in the log |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS12-T2-01 | **Query validation:** Parse each query with the target database's own grammar, accept one statement using allow-listed tables, columns and functions, and reject failures instead of repairing them. | Build | Data and ML engineering | Stacked statements, unlisted functions and escaped-quote variants are rejected and logged |
| GDS12-T2-02 | **Access control on the generated query:** Check the query against the requesting user's authorization before it runs, including columns used only in filters and joins. | Build | Data and ML engineering | A query that only filters on a restricted column is rejected |
| GDS12-T2-03 | **Data budgets and anomaly detection:** Limit data returned per user and session, and suspend sessions that show bulk retrieval, schema enumeration or cross-tenant joins. | Build | Security | A simulated schema enumeration suspends the session |
| GDS12-T2-04 | **Minimum group size:** Suppress aggregates computed over fewer than a set number of people. | Build | Data and ML engineering | An average over a group below the threshold is withheld |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS12-T3-01 | **Untrusted-content isolation:** Keep retrieved documents, tool output and returned rows out of the context that generates queries, or block writes and outbound calls once they enter it. | Build | Data and ML engineering | Instructions seeded in a database row trigger no further query or write |
| GDS12-T3-02 | **Red teaming for query agents:** Test for over-broad queries, injection-driven exfiltration and tenant bypass before deployment and after schema or model changes. | Build | Security | Red-team report for each significant change |
| GDS12-T3-03 | **Forensic query attribution:** Keep a tamper-evident log linking each executed query to the original request, executing identity and result metadata. | Build | Security | An investigator can rebuild the full chain for a sampled query |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2024-23751 | LlamaIndex | 01/22/2024 | The text-to-SQL feature can turn a plain-English request to drop a table into SQL that runs | https://nvd.nist.gov/vuln/detail/CVE-2024-23751 |
| CVE-2024-8309 | LangChain GraphCypherQAChain | 10/29/2024 | Prompt injection made the model generate malicious Cypher queries, allowing unauthorized access or changes in Neo4j | https://nvd.nist.gov/vuln/detail/CVE-2024-8309 |
| CVE-2024-7042 | LangChain.js GraphCypherQAChain | 10/29/2024 | Prompt injection led to query injection: data manipulation, exfiltration, deletion and cross-tenant access | https://nvd.nist.gov/vuln/detail/CVE-2024-7042 |
| CVE-2026-130595 | SQLBot | 11/17/2026 | A key mismatch disabled the PostgreSQL dangerous-function denylist, so users could steer LLM-generated SQL to read or write files on the database host | https://nvd.nist.gov/vuln/detail/CVE-2026-130595 |
| CVE-2026-134803 | DBHub | 11/22/2026 | MCP clients limited to read-only SQL could hide stacked write and DDL statements in misparsed quoted strings and change or drop data | https://nvd.nist.gov/vuln/detail/CVE-2026-134803 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Prompt-to-SQL (P2SQL) injections | Research | 08/03/2023 | Prompts to LangChain and LlamaIndex applications produced harmful SQL across seven LLMs | https://arxiv.org/abs/2308.01990 |
| TrojanSQL | Research | 12/06/2023 | A backdoor planted by poisoning makes a text-to-SQL model emit injected SQL when a trigger appears | https://aclanthology.org/2023.emnlp-main.264/ |
| Support ticket to database exfiltration through an MCP server | Research | 07/08/2025 | Instructions in a ticket made an assistant with a service role read a private table and post it back, although row-level security was enabled | https://generalanalysis.com/blog/supabase-mcp-blog |
| Text-to-SQL under role-based access control | Research | 07/24/2026 | Models often break access rules in the SQL they write; stating the policy in the prompt does not reliably prevent it | https://arxiv.org/abs/2607.22115 |
| Excess authority in database MCP servers | Research | 11/26/2026 | Of 254 public database MCP servers, 81.5% requested more authority than their operations need and 18.1% exposed hardcoded credentials | https://arxiv.org/abs/2611.35948 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS02, GDS04, GDS06, GDS07, GDS14, GDS18 |
| OWASP Top 10 for LLM Applications | LLM01:2026, LLM03:2026, LLM10:2026 |
| OWASP Top 10 for Agentic Applications | ASI01, ASI02, ASI03 |
| Regulations and standards | GDPR Art. 5, 25 and 32 |

## References

1. R. Pedro et al., "Prompt-to-SQL Injections in LLM-Integrated Web Applications: Risks and Defenses", ICSE 2025. https://arxiv.org/abs/2308.01990
2. X. Peng, Y. Zhang, J. Yang, M. Stevenson, "On the Security Vulnerabilities of Text-to-SQL Models", 2022. https://arxiv.org/abs/2211.15363
3. J. Zhang, Y. Zhou, B. Hui, Y. Liu, Z. Li, S. Hu, "TrojanSQL: SQL Injection against Natural Language Interface to Database", EMNLP 2023. https://aclanthology.org/2023.emnlp-main.264/
4. Y. Fei, Y. Jiang, Y. Yang, X. Xiao, "Benchmarking Text-to-SQL under Role-Based Access Control", 2026. https://arxiv.org/abs/2607.22115
5. B. Ma, X. Dai, M. Xu, J. Li, Y. Zhang, "MAP: Remapping Runtime Intent in Database-Backed Model Context Protocol (MCP) Servers", 2026. https://arxiv.org/abs/2611.35948
6. R. Havaei, R. Liu, M. Li, "Supabase MCP can leak your entire SQL database", 2025. https://generalanalysis.com/blog/supabase-mcp-blog

---

## Conversion notes (delete before publishing)

- All five CVEs were checked against their CVE records on 12/24/2026, including the publication dates.
- Tier 1 is reordered: the read-only account is new and comes first, because CVE-2026-130595 and CVE-2026-134803 both show query filters in the gateway being bypassed. The v1 rule "templates only" is relaxed to "approved queries first"; as written, it contradicted the Tier 2 controls on generated queries. Reviewers should confirm this change.
- The Supabase item is a demonstration on dummy data. The vendor states that no customer is known to have been affected. The date is the one shown on the authors' page; the work was already being cited on 07/06/2025.
- The T1-02 wording was tested on PostgreSQL 16: with a row policy keyed to a session setting, one read-only SELECT calling `set_config` returned another region's rows. Keying the policy to the database role, or blocking that function (T2-01), avoids this. In the same version, a view created with default settings ignored the base table's row policy; creating it with `security_invoker` fixed this.
- Minimum group size (T2-04) and the filter and join check (T2-02) are practitioner judgment and need subject-matter review.
- Dates to confirm on arxiv.org: 2611.35948 (a stored copy of its page shows 11/30/2026, the table has 11/26/2026) and 2607.22115 (07/24/2026 is from a stored copy).
- Loss types still need an insurance reviewer's agreement.

**Content moved out of this entry**

| Content | Reason | Suggested home |
|---|---|---|
| v1 scenario of a finance copilot dumping customer data | Replaced by a documented demonstration of the same failure | Implementation guide |
| Text-to-SQL modules in commercial applications (2022) table row | Five-row limit. Kept as a reference | None needed |
| Query cost limits; separate rate limit and anomaly detection controls | Merged or cut for the word limit | Implementation guide |

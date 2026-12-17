# GDS13:2027 — Vector Store Platform Data Security

> Vector databases with weak authentication, encryption, tenant isolation or import handling expose embeddings and metadata, or let the platform itself be compromised.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI13 |
| Data assets affected | Derived data |
| Lifecycle stage | Retrieval (RAG) |
| Property at risk | Confidentiality, Integrity, Availability |
| Loss types | Intellectual property loss, Breach response costs |
| Scope | Both |
| Owning roles | Data and ML engineering, Security |

## Why it matters

A vector database holds the meaning of an organization's documents in a form built for search. If it can be reached without a proper login, or mixes customers' data, an outsider can download the whole index and work back towards the original text. Flaws in the database software itself can hand over the server.

## What to do first

1. Make sure the vector database is not reachable from the public internet and requires a login for every function.
2. Encrypt the database and its backups.
3. Keep each customer's or team's data in its own index, enforced by the server.

## How it unfolds

Vector stores hold the semantic representation of an organization's knowledge. Four weaknesses expose it:

- **Permissive APIs and unencrypted storage:** misconfigured endpoints, unencrypted data at rest or long-lived credentials let unauthorized users query, enumerate and exfiltrate embeddings and metadata.
- **Platform flaws:** path traversal and arbitrary upload vulnerabilities escalate to data theft or remote code execution, compromising entire indexes.
- **Weak import integrity:** snapshots or bulk data files carry malicious payloads that tamper with data or execute code on import.
- **Multi-tenant edge cases:** namespace or collection confusion, default-collection fallbacks, shared caching or index layers and misapplied access conditions cause cross-tenant bleed.

Reconstruction of text from stored vectors is covered in GDS18.

## Threat actors and preconditions

- **Unauthorized accessors:** find stores deployed with weak authentication, public endpoints or poor network isolation, and extract the knowledge base at scale.
- **Inference probers:** craft queries to learn whether specific documents or topics exist. The presence of merger discussions, legal investigations or medical records can itself be confidential.
- **Poisoners:** insert misleading documents through automated or untrusted ingestion.
- **Co-tenants:** benefit from weak isolation of embeddings, metadata or query patterns.

Preconditions: exposed or unauthenticated endpoints; client-side tenant filters only; unvalidated imports.

## Scenarios

**1. A neighbour's embeddings.** A multi-tenant vector database exposes another tenant's raw embedding data through mis-scoped access controls. The attacker runs nearest-neighbour queries, downloads the entire index and then attempts to reconstruct the proprietary source documents from it.

**2. A malicious snapshot.** An attacker uploads an index snapshot containing symlinks or a crafted payload that exploits a flaw in the import process. Configuration files are overwritten or code is executed on the vector database host.

## Impact

- **Confidentiality:** data is exposed across tenants
- **Availability:** the whole environment is compromised if the vector database is exploited
- **Integrity:** a compromised store enables downstream index tampering and poisoning

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Intellectual property loss | Primary | The organization's knowledge base copied out as embeddings |
| Breach response costs | Primary | Investigating index exfiltration or host compromise |
| Contractual penalties | Secondary | Breach of tenant isolation commitments |
| Privacy liability | Secondary | Personal data recoverable from exposed embeddings and metadata |
| Data and model restoration | Secondary | Rebuilding and re-embedding a tampered index |
| Business interruption | Secondary | Retrieval unavailable while the platform is rebuilt |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS13-T1-01 | **Encryption and private networking:** Encrypt embeddings, metadata and snapshots at rest and in transit, and keep endpoints off public networks unless justified with compensating controls. | Both | Security | No vector store endpoint is reachable from the internet in a scan |
| GDS13-T1-02 | **Authentication and authorization everywhere:** Enforce strong authentication and authorization on every API endpoint, including query, insert, delete and snapshot import. | Both | Security | An unauthenticated request to any endpoint is refused |
| GDS13-T1-03 | **Per-tenant index isolation:** Give each tenant dedicated indexes or collections with server-enforced scoping; client-provided filters are never the only control. | Build | Data and ML engineering | A query with a forged tenant filter returns nothing |
| GDS13-T1-04 | **Non-root services:** Run vector store services as non-root with SELinux or AppArmor profiles, and mount data directories read-only where writes are not needed. | Build | Security | The service account cannot write outside its data directory |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS13-T2-01 | **Hardened snapshot and bulk import:** Check schema, checksums and signatures on imports, sanitize filenames, refuse symlinks, validate archive paths against an allow-list and run imports in a container. | Build | Data and ML engineering | A test snapshot containing a symlink is refused |
| GDS13-T2-02 | **Query guards and disclosure limits:** Enforce result-count limits, restrict dimensionality disclosure, rate-limit queries and alert on high-volume nearest-neighbour sweeps. | Build | Security | A simulated sweep is throttled and raises an alert |
| GDS13-T2-03 | **Lifecycle enforcement:** Propagate deletion to snapshots, backups and cached index artifacts, and rotate and re-embed sensitive corpora on schedule. | Build | Data and ML engineering | Deleted content is absent from snapshots and backups |
| GDS13-T2-04 | **Image and package hygiene:** Scan vector store images and dependencies for vulnerabilities, pin versions and enforce patch deadlines. | Both | Security | No vulnerability is open past its patch deadline |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS13-T3-01 | **Per-tenant envelope encryption:** Apply per-tenant keys to stored vectors and snapshots, so an access control failure does not yield readable data. | Both | Security | Data read with another tenant's access is unreadable |
| GDS13-T3-02 | **Embedding scope minimization:** Limit indexes to necessary, approved content so sensitive material the use case does not need is never ingested. | Build | Data and ML engineering | Index content review against the approved scope |
| GDS13-T3-03 | **Query observability and egress alerting:** Log queries with identity, filters, result counts and egress volume, and alert on bulk retrieval and egress spikes. | Build | Security | A simulated index download raises an egress alert |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2024-3829 | Qdrant | 06/03/2024 | Arbitrary file upload, with possible remote code execution | https://nvd.nist.gov/vuln/detail/CVE-2024-3829 |
| CVE-2024-3584 | Qdrant | 05/30/2024 | Path traversal through snapshot upload | https://nvd.nist.gov/vuln/detail/CVE-2024-3584 |
| CVE-2026-59442 | Spring AI | 11/23/2026 | The Typesense vector store converter mistranslated grouped filters, so tenant or access-control filters could fail and return or delete documents outside their scope | https://nvd.nist.gov/vuln/detail/CVE-2026-59442 |
| CVE-2026-126381 | n8n | 11/13/2026 | Unvalidated metadata filter keys in the OracleDB vector store node allowed SQL injection that read data the configured credential could reach | https://nvd.nist.gov/vuln/detail/CVE-2026-126381 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Geometric access control in RAG vector stores | Research | 11/10/2026 | Embedding transforms meant to enforce access policies in vector databases kept policies apart but did not keep the stored representations confidential | https://arxiv.org/abs/2611.14061 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS05, GDS11, GDS17, GDS18 |
| OWASP Top 10 for LLM Applications | LLM09:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | None specific |

## References

1. National Vulnerability Database, "CVE-2024-3829". https://nvd.nist.gov/vuln/detail/CVE-2024-3829
2. National Vulnerability Database, "CVE-2024-3584". https://nvd.nist.gov/vuln/detail/CVE-2024-3584
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 points to DSGAI04 for embedding inversion; the correct entry is GDS18.
- v1 has no References section. Its attacker text mentions research on embedding inversion without citing it.
- The snapshot scenario overlaps with GDS05; the team should decide which entry keeps it.

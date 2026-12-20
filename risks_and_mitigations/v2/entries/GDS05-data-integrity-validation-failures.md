# GDS05:2027 — Data Integrity & Validation Failures

> Ingestion and import paths accept data that passes format checks but corrupts datasets, or snapshot archives that write files onto the hosts running AI infrastructure.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI05 |
| Data assets affected | Source data, Derived data, Model artifacts |
| Lifecycle stage | Training and fine-tuning, Retrieval (RAG) |
| Property at risk | Integrity, Confidentiality |
| Loss types | Data and model restoration, Breach response costs |
| Scope | Build |
| Owning roles | Data and ML engineering, Security |

## Why it matters

AI pipelines take in files, feeds and backups from many places and mostly check only that the format looks right. A file can pass that check and still corrupt the training data, and a crafted backup can overwrite settings on the server that imports it. Everything keeps running, so the damage is found late.

## What to do first

1. Reject incoming data that does not match the expected structure, instead of loading whatever parses.
2. Restrict who can use backup and snapshot import functions on vector databases and model stores.
3. Run AI data services under accounts that cannot write outside their own folders.

## How it unfolds

Pipelines ingest uploaded files, API feeds, snapshot imports, labeling queues and third-party connectors. Validation at these boundaries often stops at format. That leaves two attack surfaces:

- **Schema and semantic validation bypass:** CSV, JSON or Parquet payloads conform to the schema but carry values chosen to do harm: extreme outliers, injected nulls, Unicode edge cases or rare patterns. They corrupt training sets or shift retrieval without raising an alert. Unlike poisoning (GDS04), this needs no standing access to the data store.
- **Import and snapshot path traversal:** vector databases, model registries and feature stores expose snapshot import or restore functions. A crafted archive with symlinks or traversal sequences can overwrite configuration files or inject code into service directories without touching the application layer.

## Threat actors and preconditions

- **Data submitters:** anyone who can upload or influence data entering training, indexing or feature stores, through public APIs, bulk imports or vendor integrations.
- **Authenticated low-privilege users:** access to an import endpoint is enough; elevated rights are not needed.
- **Holders of compromised service accounts:** reach import mechanisms from inside.

Preconditions: validation that checks format only; import routines that follow symlinks or traversal paths; services running with broad filesystem write access.

## Scenarios

**1. A snapshot that rewrites the configuration.** An attacker with access to a vector database's snapshot import endpoint crafts a backup archive containing symlinks into the host's service configuration directory. On import, a modified configuration file is written that disables authentication on the vector store's API. The service keeps running and no alert fires. An outside attacker later finds the open endpoint, takes the full embedding index and uses it to reconstruct sensitive content.

## Impact

- **Integrity:** training datasets are silently corrupted, producing degraded, biased or shifted models
- **Integrity:** arbitrary files are written on AI infrastructure hosts, enabling full compromise
- **Confidentiality:** configuration tampering removes security controls with no visible operational effect
- **Integrity:** analytics and evaluation results drawn from corrupted feature stores are unreliable

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Data and model restoration | Primary | Identifying corrupted batches, restoring clean data and retraining |
| Breach response costs | Primary | Investigating and rebuilding compromised infrastructure hosts |
| Business interruption | Secondary | Services taken down while hosts are rebuilt |
| Intellectual property loss | Secondary | Embedding indexes taken once controls are disabled |
| Third-party liability | Secondary | Decisions made on outputs from corrupted models or analytics |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS05-T1-01 | **Schema enforcement:** Enforce strict schema contracts at every ingestion boundary and pipeline stage, and block ingestion on validation failure. | Build | Data and ML engineering | A payload that breaks the schema is rejected, not partially loaded |
| GDS05-T1-02 | **Hardened import paths:** Refuse symlinks, sanitize paths and validate archive contents against an allow-list in all snapshot and backup imports. | Build | Data and ML engineering | A test archive with a traversal path is refused |
| GDS05-T1-03 | **Non-root services and read-only mounts:** Run AI infrastructure components as non-root with minimal filesystem write scope. | Build | Security | Service accounts cannot write outside their designated directories |
| GDS05-T1-04 | **Dedicated import identity and network isolation:** Give snapshot and import endpoints their own identity, restrict them to allow-listed sources and keep them off networks untrusted users can reach. | Build | Security | A retrieval or indexing identity cannot call the import endpoint, and it is unreachable from an untrusted network |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS05-T2-01 | **Cryptographic integrity verification:** Require signed datasets, snapshots and checkpoints, with checksum verification on every import and promotion. | Build | Security | An unsigned dataset or snapshot is rejected |
| GDS05-T2-02 | **Semantic validation:** Check incoming payloads against expected distributions and block those that are structurally valid but anomalous. | Build | Data and ML engineering | A seeded batch of extreme outliers is blocked |
| GDS05-T2-03 | **Containerized import routines:** Run import and restore operations in isolated containers with no host filesystem write access beyond the target. | Build | Data and ML engineering | An import process cannot write to host configuration paths |
| GDS05-T2-04 | **Import monitoring:** Rate-limit import and restore endpoints and alert on unusual import activity, such as a sudden burst. | Build | Security | A test burst of imports is throttled and raises an alert |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS05-T3-01 | **Ingestion anomaly detection:** Apply automated statistical and semantic anomaly detection to incoming datasets, and quarantine outlier batches and imported indexes before training, indexing or going live. | Build | Data and ML engineering | Quarantine log shows flagged batches and imported indexes held before promotion |
| GDS05-T3-02 | **Mandatory access controls:** Apply SELinux or AppArmor profiles to vector store, model registry and feature store processes. | Build | Security | Profiles are enforced on every production host |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2024-3584 | Qdrant | 05/30/2024 | Path traversal in snapshot upload allowed arbitrary file write on the host | https://nvd.nist.gov/vuln/detail/CVE-2024-3584 |
| CVE-2024-3829 | Qdrant | 06/03/2024 | Symlinks in a snapshot allowed arbitrary file read and write on the host during recovery | https://nvd.nist.gov/vuln/detail/CVE-2024-3829 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Office document extraction divergence | Research | 11/04/2026 | Text extractors used by LLM applications read content people cannot see and drop content they can, so a document that looks correct can feed the model different data | https://arxiv.org/abs/2611.05806 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS04, GDS13, GDS17, GDS21 |
| OWASP Top 10 for LLM Applications | LLM05:2026, LLM09:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | None specific |

## References

1. National Vulnerability Database, "CVE-2024-3584". https://nvd.nist.gov/vuln/detail/CVE-2024-3584
2. National Vulnerability Database, "CVE-2024-3829". https://nvd.nist.gov/vuln/detail/CVE-2024-3829
3. Penghui Li, "When File Ingestion Misleads Language Models: Measuring and Mitigating Divergences in Office Documents", 2026. https://arxiv.org/abs/2611.05806
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 has no References section for this entry; only the two CVE records are listed.

# GDS07:2027 — Data Governance, Lifecycle & Classification for AI Systems

> Missing classification, retention and lineage carry forward into embeddings, fine-tuned weights, logs and backups, where they outlive the source data and are hard or impossible to reverse.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI07 |
| Data assets affected | Source data, Derived data, Model artifacts, Operational exhaust, Agent state |
| Lifecycle stage | Training and fine-tuning, Retrieval (RAG), Agent memory, Telemetry |
| Property at risk | Compliance, Confidentiality |
| Loss types | Regulatory fines and penalties, Data and model restoration |
| Scope | Both |
| Owning roles | Privacy and legal, Data and ML engineering, Security |

## Why it matters

In an ordinary database, a missing label or an overdue deletion stays where it is. In an AI system it is copied into search indexes, trained models and backups that nobody listed. When a customer asks to be deleted, or a regulator asks where the training data came from, the organization cannot answer or act.

## What to do first

1. Label sensitive data before it enters any AI pipeline, and scan for personal data and secrets at the entry point.
2. When you delete a record, also delete what was built from it: search index entries, caches and backups.
3. Keep a simple record of which data went into which model or index.

## How it unfolds

In conventional systems a governance failure stays in the layer where it occurs. In AI pipelines it propagates into derived artifacts. The pattern has three compounding stages:

- **Data enters without classification:** a file of patient notes has no health data label; a document with embedded API keys passes ingestion because no scanner sits at that stage; merged datasets carry conflicting sensitivity tags. Controls that depend on sensitivity tier have nothing to act on.
- **Lifecycle obligations stop at the source:** the source record is deleted, but the embedding built from it stays in the vector store, the fine-tuning run that used it is not linked to it, and a backup still holds the raw content. A later re-index from that backup puts the deleted record back into retrieval.
- **Lineage gaps block remediation:** nothing links training runs to dataset versions or consent records to data. The organization cannot scope an incident, prove compliance, or target retraining or unlearning.

Agent memory adds a further route: an agent with access to restricted data writes a summary into a shared memory store. The summary carries no link to its source, so later readers never meet the source's access check.

## Threat actors and preconditions

Usually there is no attacker. The failure is internal and surfaces when a deletion request, an audit or an incident arrives.

- **Internal teams:** ingest unclassified or misclassified data that AI systems then use or surface.
- **Attackers using legitimate AI workflows:** exploit the way AI retrieves from many sources, synthesizes and exports into chats, tickets, emails or tools, to aggregate and exfiltrate sensitive data at scale.
- **Users of shared agent memory:** retrieve content derived from sources they cannot open, by accident or with crafted queries.
- **Regulators and data subjects:** expose the gap by asking for proof.

Preconditions: no classification at ingestion; retention applied to source records only; no data-to-model lineage.

## Scenarios

**1. Deleted data returns from a backup.** A customer's records are removed from the operational database after a GDPR erasure request. They had been ingested into a RAG pipeline three months earlier. The embeddings remain, and a nightly backup still holds the raw records. Six weeks later a vector store migration re-indexes from that backup and the customer's data is live again. No lineage links the embeddings to the source, so the erasure cannot be verified or repeated.

**2. The salary summary in team memory.** A finance analyst's agent reads a restricted salary column and saves a summary to the team's shared memory: costs are driven by three senior hires, with approximate pay. A colleague who is denied the salary column asks their own agent about the team's budget. It retrieves the summary and repeats the figures. The colleague never queried the database, so it had nothing to refuse or log.

## Impact

- **Compliance:** erasure obligations are violated because derived artifacts persist after the source is deleted
- **Compliance:** lawful basis for training data cannot be proven, leading to audit failure and enforcement
- **Confidentiality:** sensitive or misclassified data spreads into embeddings, weights, logs and backups beyond intended access controls
- **Compliance:** an incident cannot be scoped or remediated without data-to-model lineage

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Regulatory fines and penalties | Primary | Unmet erasure requests and no proof of lawful basis for training data |
| Data and model restoration | Primary | Purging derived artifacts and retraining when contributions cannot be isolated |
| Breach response costs | Secondary | Wider and slower investigations because the blast radius cannot be scoped |
| Privacy liability | Secondary | Claims from people whose deleted data resurfaced |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS07-T1-01 | **Classification propagation:** Enforce sensitivity labels and retention obligations on all derived artifacts: embeddings, logs, backups and fine-tuning datasets. | Build | Data and ML engineering | Sampled embeddings and backups carry the label of their source |
| GDS07-T1-02 | **Pipeline ingress scanning:** Detect personal data, health data and secrets at every ingestion boundary, and re-evaluate classification where datasets merge. | Both | Security | A seeded record with personal data or a secret is caught at ingestion |
| GDS07-T1-03 | **Automated retention enforcement:** Automate backup expiry, purge scheduling and cryptographic erasure across raw data and derived artifacts. | Build | Data and ML engineering | Expired test data is absent from raw and derived stores after the purge run |
| GDS07-T1-04 | **Write scope check for agent memory:** Block an agent from saving content to a memory store with a wider audience than the most restricted source it drew on. | Build | Security | A summary of a restricted column is refused by team memory, and the refusal is logged |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS07-T2-01 | **Erasure verification tests:** Run simulated deletions that check removal from the database, logs, embeddings, backups and agent memory, as a standard pipeline test. | Build | Privacy and legal | The simulated deletion test passes on every release |
| GDS07-T2-02 | **Expiry for agent context:** Apply a time-to-live to persistent agent memory, cached retrievals and temporary context. | Build | Data and ML engineering | No agent memory or cache entry is older than its time-to-live |
| GDS07-T2-03 | **Data catalog with mandatory tags:** Require source, licence and owner tags, emit lineage events at every pipeline stage, and check provenance before promotion. | Both | Data and ML engineering | No dataset is promoted without all three tags |
| GDS07-T2-04 | **Lineage check on recall:** Store source identifiers with each agent memory, and return it only to a reader entitled to every source; withhold memories with no recorded source. | Build | Security | A user denied the source is denied the memory, by direct lookup and by search |
| GDS07-T2-05 | **Revocation propagation:** When access to a source is withdrawn or its classification is raised, re-evaluate the memories and other artifacts derived from it. | Build | Data and ML engineering | After access to a test source is revoked, its derived memories stop being returned to that user |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS07-T3-01 | **Data-to-model lineage registry:** Link training runs to versioned dataset snapshots in a durable, queryable record that supports targeted retraining and erasure scoping. | Build | Data and ML engineering | For a given record, the registry lists every model trained on it |
| GDS07-T3-02 | **Derived-artifact inventory:** Maintain a live map from source records to all derived artifacts, so erasure propagates without manual enumeration. | Build | Privacy and legal | An erasure request produces a complete artifact list automatically |

## Known CVEs and exploits

None. This is a governance and pipeline architecture failure. The evidence is regulatory enforcement where organizations could not show lawful basis for training data or satisfy erasure requests.

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Memory extraction from agents (MEXTRA) | Research | 02/17/2025 | An attacker who can only send questions can pull stored private records out of an agent's memory | https://arxiv.org/abs/2502.13172 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS08, GDS11, GDS14, GDS17 |
| OWASP Top 10 for LLM Applications | LLM02:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR Art. 5, 17 and 30, EU AI Act Art. 10 |

## References

1. B. Wang et al., "Unveiling Privacy Risks in LLM Agent Memory", 2025. https://arxiv.org/abs/2502.13172
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 has no References section and names no specific enforcement action. References to relevant enforcement actions should be added.
- The agent memory material (scenario 2, T1-04, T2-04, T2-05) comes from the closed proposal "Derived Artifact Scope Loss" (#129), at the maintainer's suggestion.
- Scenario 2 is illustrative. MEXTRA shows that stored memories can be extracted by queries alone; it does not test loss of source restrictions.

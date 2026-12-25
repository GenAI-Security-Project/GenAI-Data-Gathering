# GDS17:2027 — Data Availability & Resilience Failures in AI Pipelines

> Vector stores, embedding services and model registries saturate, fail over to stale copies or are corrupted, so AI systems answer from wrong, outdated or deleted data with no visible error.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI17 |
| Data assets affected | Derived data, Model artifacts |
| Lifecycle stage | Retrieval (RAG), Inference |
| Property at risk | Availability, Integrity, Compliance |
| Loss types | Business interruption, Data and model restoration |
| Scope | Both |
| Owning roles | Data and ML engineering, Security |

## Why it matters

When the data behind an AI assistant is overloaded, out of date or damaged, the assistant does not stop. It keeps answering confidently from the wrong information, and the dashboards stay green. A backup copy can even bring back data the company had deleted on purpose.

## What to do first

1. Make the assistant say so, or stop, when it is running on a backup copy of its data.
2. Limit how many searches any one user or agent can run against the index.
3. Test that restoring from backup gives correct answers, not just that the restore completes.

## How it unfolds

In RAG applications, every response depends on the freshness, consistency and availability of the vector store at query time. When that layer degrades, the result is silent misinformation, not an error page. Three patterns are specific to GenAI:

- **Vector store saturation:** similarity search scales with index size and query complexity. A hostile actor, or an under-governed agent issuing high-recall queries in a loop, saturates the endpoint. Latency and errors degrade every application sharing that retrieval tier before any circuit breaker fires.
- **Stale data after failover:** a replica or cold backup may be hours or days behind. If the application fails over silently, answers rest on outdated or revoked data, including records deliberately deleted from the primary index.
- **Registry and store corruption:** after ransomware or targeted corruption, recovery works only if integrity was verified at backup time. Generic restore drills that count rows do not show that a restored index returns correct neighbours or that a checkpoint behaves as expected.

## Threat actors and preconditions

- **Hostile actors:** flood vector endpoints, or block, delay, selectively drop or subtly corrupt upstream data feeds.
- **Under-governed agents:** saturate retrieval with looping queries; no attacker is involved.
- **Ransomware operators:** corrupt model registries, embedding stores or adapter snapshots.
- **Dependency attackers:** hit a weak shared dependency so that failure cascades across training, inference and automation.

Preconditions: silent failover; no rate limits at the retrieval tier; restore procedures never tested on AI artifacts.

## Scenarios

**1. Failover to a stale replica.** A SaaS platform's vector database saturates under a burst of agent-driven retrieval queries and fails over automatically to a replica that is 18 hours behind. No staleness signal reaches the model or the users. For several hours the assistant answers from the old index, including records of a customer whose data was erased the day before. The compliance team finds the exposure in an audit two weeks later.

## Impact

- **Integrity:** response accuracy degrades silently, with no error visible to users
- **Compliance:** failover replicas serve data that was deliberately deleted from the primary index
- **Availability:** vector endpoint saturation breaches service levels and costs revenue
- **Availability:** recovery of embedding indexes and model checkpoints cannot be validated by standard restore procedures

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Business interruption | Primary | Degraded or unavailable AI services across every application sharing the retrieval tier |
| Data and model restoration | Primary | Rebuilding indexes and validating or retraining models after corruption |
| Contractual penalties | Secondary | Missed service levels |
| Regulatory fines and penalties | Secondary | Erased data served again from a stale replica |
| Third-party liability | Secondary | Customers acting on outdated or wrong answers |
| Fraud and extortion | Secondary | Ransom demands after registry or store corruption |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS17-T1-01 | **Staleness signalling:** Carry index freshness metadata through the RAG pipeline and prohibit silent failover to stale replicas. | Build | Data and ML engineering | A failover drill surfaces a staleness signal to the application |
| GDS17-T1-02 | **Rate limiting on vector endpoints:** Enforce query rate limits and circuit breakers at the retrieval tier. | Build | Data and ML engineering | A looping test client is throttled before latency degrades for others |
| GDS17-T1-03 | **RAG-specific service levels and observability:** Instrument and monitor latency, freshness and semantic quality. | Build | Data and ML engineering | Dashboards and alerts exist for all three measures |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS17-T2-01 | **Erasure-aware replication:** Propagate erasure operations synchronously to all replicas and failover targets. | Build | Data and ML engineering | Records erased on the primary are absent from all replicas, and pre-cutover probes after restoring a snapshot predating deletion and revocation return permitted records but no erased records, records now denied to the caller or other tenants’ private records |
| GDS17-T2-02 | **AI-artifact backup validation:** Include semantic correctness checks for embedding indexes and model checkpoints in restore drills. | Build | Data and ML engineering | The drill report confirms backup integrity before use, intact indexes and checkpoints compatible with the serving pipeline before cutover, and retrieval of expected documents that support the generated answers |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS17-T3-01 | **Semantic probe suite:** Run regression tests of retrieval quality against known-good query and result pairs on every restore and continuously in production. | Build | Data and ML engineering | Recorded scores for representative queries after each restore and in production meet predefined, documented tolerances against an approved baseline reflecting current access and erasures, with no unauthorized results |
| GDS17-T3-02 | **Recovery objectives for AI components:** Define and contractually enforce recovery time and recovery point objectives for vector stores, model registries and embedding pipelines as distinct tiers. | Both | Security | At least annually, drills show each tier meets its documented RTO (disruption to validated recovery) and RPO (age of the last consistent state actually restored, measured at disruption) |

## Known CVEs and exploits

None. The failure is architectural: how RAG pipelines handle retrieval degradation and failover. The evidence is operational incidents involving vector database outages and their effect on application correctness.

## Incidents and research

None recorded in v1.

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS05, GDS07, GDS13 |
| OWASP Top 10 for LLM Applications | LLM06:2026, LLM09:2026 |
| OWASP Top 10 for Agentic Applications | ASI08 |
| Regulations and standards | GDPR Art. 17 |

## References

1. None listed in v1. References to documented vector database outages should be added.
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 has no References section and names no specific incident.

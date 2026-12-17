# GDS08:2027 — Non-Compliance & Regulatory Violations

> AI systems process personal data without a provable lawful basis, cannot verifiably erase it from models and indexes, and lack the lineage needed to demonstrate compliance.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI08 |
| Data assets affected | Source data, Derived data, Model artifacts |
| Lifecycle stage | Training and fine-tuning, Retrieval (RAG), Inference |
| Property at risk | Compliance |
| Loss types | Regulatory fines and penalties, Business interruption, Privacy liability |
| Scope | Both |
| Owning roles | Privacy and legal, Data and ML engineering |

## Why it matters

Privacy law assumes data can be found and deleted. Once personal data has trained a model or built a search index, deleting the original record is not enough, and many organizations cannot show what was used or why. The result is fines, orders to stop using a model and, in the EU, exclusion from the market.

## What to do first

1. Before training on or indexing personal data, write down the legal basis and the purpose.
2. Run a privacy impact assessment for each AI system that uses personal data.
3. Extend deletion and retention rules to search indexes, caches and model files, not only databases.

## How it unfolds

Regulatory exposure rarely starts as a single event. It appears when technical risks covered elsewhere in this document go unmitigated and meet enforceable obligations. Three patterns trigger different regulatory mechanisms:

- **Unlawful basis and consent failure:** training data collected with no documented lawful basis, consent never captured or since expired, purposes not disclosed at collection. Because the data has already been trained on and indexed, deleting the source does not undo the processing.
- **The erasure gap:** removing raw records is not verifiable erasure when the information remains in base weights, adapters, embeddings and cached retrievals, which current unlearning techniques cannot fully remediate. Erasure rights were designed for systems where deletion is complete.
- **No lineage at the point of obligation:** asked for proof of lawful basis or confirmation of erasure, the organization cannot trace a source record to its derived artifacts. This is an architecture failure that legal counsel cannot resolve.

## Threat actors and preconditions

- **Regulators, litigants and journalists:** file subject access requests, ask for training data disclosures, or analyze outputs for evidence of unlawful processing. No technical skill is needed.
- **Data subjects:** exercise access and erasure rights.
- **Technical adversaries:** exploit jurisdictional misalignment by targeting cross-border data flows or AI infrastructure hosted in weaker regulatory environments.

Precondition: governance and technical controls have diverged.

## Scenarios

**1. An erasure request the system cannot honour.** A user submits a deletion request under GDPR Article 17. The organization removes the record from its CRM and data lake. The record was ingested into a RAG pipeline six months earlier, so its embedding still surfaces in retrieval. The same data was used in a fine-tuning run with no model-to-data lineage, so retraining cannot be scoped. The supervisory authority opens a formal investigation while the model stays in production.

## Impact

- **Compliance:** fines and enforcement orders under GDPR, HIPAA, CCPA/CPRA and the EU AI Act
- **Compliance:** civil liability for violations of data subject rights
- **Availability:** injunctions requiring model inference to be suspended or deployed models deleted
- **Availability:** high-risk systems barred from the EU market until compliance is shown

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Regulatory fines and penalties | Primary | Enforcement for unlawful processing and unverifiable erasure |
| Business interruption | Primary | Inference suspended, a model deleted, or a product kept off a market by order |
| Privacy liability | Primary | Civil claims for rights violations |
| Data and model restoration | Secondary | Retraining models without the affected data |
| Reputational harm | Secondary | A public investigation or enforcement notice |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS08-T1-01 | **Impact assessments for AI systems:** Require a data protection impact assessment before training or deploying a model on personal data, covering derived artifacts explicitly. | Build | Privacy and legal | A completed assessment exists for every AI system using personal data |
| GDS08-T1-02 | **Lawful basis documentation:** Document lawful bases and purposes in a data map that extends to embeddings, fine-tuned weights and retrieval indexes. | Build | Privacy and legal | Each training dataset and index has a recorded lawful basis |
| GDS08-T1-03 | **Retention and erasure in ML pipelines:** Apply automated retention and erasure workflows to embedding stores, model artifacts and cached retrievals on the same basis as source data. | Build | Data and ML engineering | A test erasure removes the record from derived stores |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS08-T2-01 | **Consent lifecycle management:** Propagate consent status to derived artifacts and block re-ingestion of records whose consent has lapsed or been withdrawn. | Build | Data and ML engineering | A record with withdrawn consent is refused at re-ingestion |
| GDS08-T2-02 | **EU AI Act Article 10 readiness:** Assess training data governance against Article 10 for any system that may be high-risk, with a remediation roadmap. | Build | Privacy and legal | Gap assessment and roadmap on file for each candidate system |
| GDS08-T2-03 | **Records of processing extended to AI:** Create Article 30 records for all AI training and inference processing, including model providers and vector store vendors as sub-processors. | Build | Privacy and legal | Every AI processing activity appears in the records of processing |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS08-T3-01 | **Unlearning readiness:** Maintain versioned data-to-model linkage as a first-class artifact so targeted retraining can be scoped (see GDS07). | Build | Data and ML engineering | The affected models can be listed for any given record |
| GDS08-T3-02 | **Automated compliance posture monitoring:** Continuously flag gaps in lawful basis coverage, expired consent and unverified erasure across the derived artifact inventory. | Both | Privacy and legal | A regular posture report with tracked remediation |

## Known CVEs and exploits

None. Non-compliance is a downstream consequence of technical failures. Token leaks, dataset exposures and vector store misconfigurations covered in other entries are often what triggers an investigation.

## Incidents and research

None recorded in v1.

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS07, GDS10, GDS18 |
| OWASP Top 10 for LLM Applications | LLM02:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR Art. 5, 17, 22 and 30; HIPAA; CCPA/CPRA; EU AI Act Art. 10, 13 and 14; Colorado AI Act |

## References

1. None listed in v1. References to relevant enforcement actions should be added.
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 gives August 2026 as the EU AI Act Article 10 deadline. That date has passed and the current timetable needs checking before publication.
- v1's separate 'Regulatory mapping' section is folded into the Mappings table.

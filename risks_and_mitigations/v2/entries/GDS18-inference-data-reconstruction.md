# GDS18:2027 — Inference & Data Reconstruction

> Through repeated querying, attackers infer whether specific records were in training data, or reconstruct sensitive attributes and text from model outputs, confidence scores and embeddings.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI18 |
| Data assets affected | Model artifacts, Derived data |
| Lifecycle stage | Inference, Retrieval (RAG), Agent memory |
| Property at risk | Confidentiality |
| Loss types | Privacy liability, Regulatory fines and penalties |
| Scope | Build |
| Owning roles | Data and ML engineering, Security |

## Why it matters

Someone can learn private facts from an AI system without it ever showing them a record. By asking thousands of slightly different questions and watching how confident the answers are, they can work out whether a person's data was used in training, or rebuild documents from stored embeddings. No single answer looks like a leak.

## What to do first

1. Limit how many queries one user or key can send.
2. Do not return confidence scores or raw embeddings unless a use really needs them.
3. Restrict who can query the vector index directly.

## How it unfolds

Attackers iterate queries and accumulate small signals:

- **Membership inference:** determining whether a specific record was in the training data.
- **Model inversion:** progressively reconstructing sensitive attributes or samples.
- **Embedding inversion:** approximating original text through nearest-neighbour relationships or confidence differences in a vector store.
- **Signals without text:** a model that returns no text can still leak through probability scores or embedding similarities, which should be treated as sensitive outputs.
- **Amplification:** RAG pipelines and agent memory add repeated querying, cached responses and signals that build up across interactions, revealing what no single query would.

## Threat actors and preconditions

- **Statistical probers:** treat the model as an oracle, measuring variations in output probability, ranking, latency or embedding distance and aggregating them over thousands of structured queries.
- **Campaign operators:** spread queries across accounts and paraphrase prompts to evade rate limits, or trigger retrieval refreshes and exploit memory persistence to amplify the signal.
- **Linkers:** combine a partial inferred attribute, such as a rare condition appearing in training, with public records or leaked datasets to identify a person.

Preconditions: confidence values exposed; unrestricted nearest-neighbour queries or embedding export; models overfitted on sensitive cohorts.

## Scenarios

**1. Confirming a patient was in the training set.** An attacker probes a healthcare model with carefully varied health details and, from the pattern of responses, infers that a well-known patient's records were part of the training set. No record was ever displayed.

**2. Rebuilding documents from a vector index.** An attacker runs nearest-neighbour queries against a mis-scoped vector database and uses the results to approximate or reconstruct the proprietary documents from which the embeddings were created.

## Impact

- **Confidentiality:** sensitive facts about individuals are inferred even though no raw data is exposed or retrieved
- **Confidentiality:** proprietary documents are approximated from embeddings
- **Compliance:** the inference counts as a data breach, with legal penalties and loss of user trust

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Privacy liability | Primary | Claims from people whose presence or attributes in training data were inferred |
| Regulatory fines and penalties | Primary | Inference of sensitive data treated as a personal data breach |
| Intellectual property loss | Secondary | Proprietary documents reconstructed from embeddings |
| Breach response costs | Secondary | Investigating slow, distributed probing campaigns |
| Reputational harm | Secondary | Loss of user trust once inference is demonstrated |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS18-T1-01 | **Access throttling and query budgets:** Enforce rate limits and per-session budgets on inference endpoints, embedding APIs and vector queries, with alerting and automatic throttling on probing patterns. | Build | Security | A scripted high-frequency probe is throttled and alerted |
| GDS18-T1-02 | **Output confidence bounding:** Do not expose probability scores, logits or raw confidence by default; bound or quantize them where they are needed. | Build | Data and ML engineering | API responses contain no raw confidence values |
| GDS18-T1-03 | **Vector store access control and neighbour limits:** Enforce access control on embedding query APIs, restrict the number of neighbours returned and disable raw embedding export except for authorized consumers. | Build | Data and ML engineering | An unauthorized export attempt is refused |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS18-T2-01 | **Differential privacy for fine-tuning:** Apply differentially private training to fine-tuning and adapter training on sensitive cohorts, with the privacy budget set to their sensitivity. | Build | Data and ML engineering | Documented privacy budget for each fine-tuning run |
| GDS18-T2-02 | **Embedding noise and dimensionality reduction:** Add noise to or reduce the dimensions of embeddings before storing them, where a reduced representation is enough. | Build | Data and ML engineering | Stored embeddings match the reduced specification |
| GDS18-T2-03 | **Membership inference auditing:** Evaluate deployed models and adapters periodically with current membership inference methods. | Build | Security | Audit result below the agreed threshold |
| GDS18-T2-04 | **Adapter extractability audits:** Audit fine-tuned checkpoints and adapters for extractable training data before deployment and after each run, and restrict downloads. | Build | Data and ML engineering | Audit record for each adapter release |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS18-T3-01 | **Embedding inversion monitoring:** Detect systematic probing of embedding space, such as high-volume neighbour queries and sweep patterns, with alerting and session suspension. | Build | Security | A simulated sweep suspends the session |
| GDS18-T3-02 | **Shadow model red teaming:** Quantify how extractable training data is, using shadow model attacks and likelihood ratio tests, before release. | Build | Security | Red-team report for each release |
| GDS18-T3-03 | **Response randomization:** Add controlled randomization to outputs for queries near decision boundaries or involving sensitive attributes. | Build | Data and ML engineering | Repeated identical sensitive queries do not return a stable signal |
| GDS18-T3-04 | **Watermarking and input validation:** Watermark sensitive training cohorts to detect unauthorized extraction, and validate inputs to block probing queries. | Build | Data and ML engineering | A watermarked sample is detectable in a test extraction |

## Known CVEs and exploits

None. No canonical CVE exists for this risk.

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Embedding inversion on commercial models | Research | 11/03/2026 | Source text was reconstructed from commercial embedding vectors, with exact matches for 47.4% of short health-related instructions in the best case | https://arxiv.org/abs/2611.05716 |
| Temporal membership inference | Research | 11/04/2026 | A black-box attack on continually updated models inferred whether and when a sample entered training | https://arxiv.org/abs/2611.05781 |
| Frequency-conditioned extraction from fine-tuned models | Research | 11/23/2026 | Email addresses and phone numbers repeated in fine-tuning data became extractable after model-dependent repetition counts; gradient clipping delayed but did not prevent it | https://arxiv.org/abs/2611.31581 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS10, GDS13, GDS20 |
| OWASP Top 10 for LLM Applications | LLM02:2026, LLM09:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR, HIPAA |

## References

1. None listed in v1. Research on membership inference and embedding inversion should be cited.
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 points to DSGAI05 for vector store controls; the correct entry is GDS13.
- v1 names no research for membership inference or embedding inversion, although the techniques are well documented.

**Content moved out of this entry**

| v1 content | Reason | Suggested home |
|---|---|---|
| Anthropic write-up on detecting distillation attacks | It concerns model extraction, not data reconstruction | GDS20 |

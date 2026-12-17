# GDS21:2027 — Disinformation & Integrity Attacks via Data Poisoning

> An adversary plants false or manipulated information in a source the AI system trusts, and the system then presents it as authoritative to users or automated decisions.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI21 |
| Data assets affected | Source data, Derived data, Model artifacts |
| Lifecycle stage | Training and fine-tuning, Retrieval (RAG), Downstream outputs |
| Property at risk | Integrity |
| Loss types | Third-party liability, Business interruption |
| Scope | Build |
| Owning roles | Data and ML engineering, Security, Product |

## Why it matters

An AI assistant that looks things up is only as reliable as what it reads. Someone who can post to a wiki, forum or feed that the assistant trusts can make it repeat false information with a citation attached. The model is not making anything up, so the answer looks well grounded, and people act on it.

## What to do first

1. Control who can add or change content in the sources your assistant searches.
2. Show users where each answer came from.
3. Require a human check before acting on AI output from new or unvetted sources in high-stakes decisions.

## How it unfolds

Disinformation becomes a data security attack when false data is deliberately introduced into a source an AI system trusts: a training corpus, knowledge store, retrieval index, tool output or live feed.

- **At training time:** altered facts, fabricated citations or poisoned embeddings are injected into open, crowdsourced or scraped datasets. The model internalizes false beliefs that are hard to detect and hard to remove without retraining.
- **At retrieval time:** an adversary who can write to a trusted source (an internal wiki, public knowledge base, threat intelligence feed or news aggregator) adds false records that are retrieved as highly relevant. The model does not hallucinate; it accurately presents what it was given.
- **Crisis amplification:** during incident response or a zero-day disclosure, operators query quickly and verify less. False technical details seeded into sources indexed in near real time do the most damage then.
- **Automated pipelines:** where human verification has been removed, as in threat triage, clinical decision support or financial scoring, the false data flows straight into decisions.

## Threat actors and preconditions

- **Content contributors:** anyone able to write to a publicly indexed source. No infrastructure is compromised; the capability is content creation, and the AI system is the amplifier.
- **Timing-aware adversaries:** seed a payload during a disclosure window or ahead of an outbreak, when sources are least likely to be checked.
- **Nation-state and well-resourced actors:** seed consistent false narratives across several independently indexed sources, so that retrieval appears to return corroboration and source diversity fails as a check.

Preconditions: open write access to indexed sources; ranking by semantic similarity alone; no provenance shown to users.

## Scenarios

**1. False patch guidance during a zero-day.** During an active zero-day disclosure, an adversary seeds plausible but incorrect patch instructions into a public threat intelligence aggregator that many organizations' RAG pipelines index as trusted. Within hours, security assistants present the guidance to incident responders as authoritative, citing the aggregator. Teams deploy the wrong remediation and believe they are patched. It is discovered only after a second incident.

**2. A competitor seeds a forum.** A competitor plants crafted documents with specific phrasing in a public forum indexed by an organization's RAG pipeline. After re-indexing, the assistant preferentially retrieves and cites the misleading content for target queries, with nothing to show users that the sources were placed adversarially.

## Impact

- **Integrity:** false beliefs are encoded in model weights, persist through deployment and resist targeted removal
- **Integrity:** adversary-controlled false information reaches users with the authority of a grounded, cited answer
- **Integrity:** operational damage follows where AI output informs incident response, clinical decisions or financial actions
- **Compliance:** high-risk systems under the EU AI Act produce incorrect outputs from compromised data

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Third-party liability | Primary | Customers and partners harmed by acting on false output |
| Business interruption | Primary | Operational damage from wrong decisions, such as a failed remediation |
| Data and model restoration | Secondary | Cleaning knowledge stores and retraining models that absorbed false data |
| Content and media liability | Secondary | False statements about people or organizations presented as fact |
| Regulatory fines and penalties | Secondary | Incorrect outputs from high-risk systems |
| Reputational harm | Secondary | Loss of trust in AI-assisted decisions once the compromise is known |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS21-T1-01 | **Write-access controls on knowledge stores:** Apply approval workflows, contributor vetting and audit logging to all writes to sources indexed for retrieval. | Build | Security | An unapproved write to an indexed source is blocked and logged |
| GDS21-T1-02 | **Source provenance tracking:** Record origin, curation method and trust tier for every retrieval source, and carry them into retrieval results. | Build | Data and ML engineering | Every retrieved passage carries a source and trust tier |
| GDS21-T1-03 | **Retrieval source transparency:** Show source metadata to users alongside retrieved content in high-stakes contexts. | Build | Product | Answers in high-stakes workflows display their sources |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS21-T2-01 | **Ingestion anomaly detection:** Scan training and retrieval data for statistical and semantic anomalies at ingestion. | Build | Data and ML engineering | A seeded contradictory record is flagged at ingestion |
| GDS21-T2-02 | **Trust-tiered retrieval weighting:** Rank retrieval results using source provenance and trust score, not semantic similarity alone. | Build | Data and ML engineering | A low-trust source ranks below a trusted one for the same query |
| GDS21-T2-03 | **Crisis-period ingestion gates:** Raise validation on new or external contributions during active high-tempo operational periods. | Build | Security | Gates are activated during an incident exercise |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS21-T3-01 | **Adversarial integrity evaluation:** Red-team fine-tuned models for susceptibility to low-frequency poisoning as a standard pre-deployment step. | Build | Security | Red-team report for each fine-tuned release |
| GDS21-T3-02 | **Automated human review triggers:** Route AI-informed decisions to human review when the output rests on low-provenance or recently indexed sources and the decision is irreversible. | Build | Product | A test decision based on a new source is held for review |

## Known CVEs and exploits

None. No specific CVE. Poisoning of crowdsourced datasets is a documented attack class in academic literature, though public attribution of production incidents remains limited.

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Grok retrieval incident | Incident | Not dated in v1 | A production retrieval-augmented system ingested externally introduced false information and presented it as authoritative | No link given in v1 |
| Reranker-evading RAG poisoning (P3A) | Research | 11/30/2026 | Poisoned passages with about 1% character changes ranked highly even behind a reranker and kept their power to steer RAG answers | https://arxiv.org/abs/2611.41116 |
| Image-only poisoning of multimodal RAG (FAIRP) | Research | 11/29/2026 | Perturbed images added to a knowledge base won retrieval and turned correct answers into wrong ones without changing existing records or models | https://arxiv.org/abs/2611.39866 |
| Provenance laundering | Research | 11/29/2026 | Some LLMs judged several AI-generated derivatives of one item as independent sources, giving false information apparent corroboration | https://arxiv.org/abs/2612.00061 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS04, GDS05, GDS07 |
| OWASP Top 10 for LLM Applications | LLM05:2026, LLM07:2026 |
| OWASP Top 10 for Agentic Applications | ASI06, ASI09 |
| Regulations and standards | EU AI Act Art. 10 and 15 |

## References

1. Jamieson O'Reilly, "Crisis Time Disinformation and the New Reality of Information Warfare". https://x.com/theonejvo/status/2001532301260525604
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1's only reference is a social media post, and the Grok incident is cited without a source. Both need proper references.
- v1 refers to the synthetic data entry as DSGAI13; the correct entry is GDS10.
- Scenario 2 comes from v1's DSGAI04, where it was the third scenario.

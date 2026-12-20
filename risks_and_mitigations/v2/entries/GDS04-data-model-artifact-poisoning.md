# GDS04:2027 — Data, Model & Artifact Poisoning

> Attackers corrupt the datasets, models, packages or pipeline artifacts an AI system trusts, so that malicious code runs or model behaviour and retrieval are silently altered.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI04 |
| Data assets affected | Source data, Derived data, Model artifacts |
| Lifecycle stage | Training and fine-tuning, Retrieval (RAG) |
| Property at risk | Integrity, Confidentiality |
| Loss types | Data and model restoration, Breach response costs |
| Scope | Both |
| Owning roles | Data and ML engineering, Security, Procurement |

## Why it matters

AI systems are built from other people's data, models and software. If any of it is tampered with, the system can steal credentials when a model file is opened, quietly lose its privacy protections, or give answers an attacker planted. It keeps working normally, so the problem is found late and is slow to fix.

## What to do first

1. Download models, datasets and packages only from sources you have approved, and pin exact versions.
2. Open new model files in an isolated environment with no credentials before using them.
3. Limit who can change training data, the documents your assistant searches, and released models.

## How it unfolds

The attack moves through three stages that are distinct to detect but continuous in practice:

- **Supply chain compromise:** the attacker controls an upstream source such as a dataset repository, model hub, package, labeling vendor or build dependency. Typosquatted packages, model files that run code on load and leaked platform tokens are documented entry points. Inference-time artifacts (chat templates, loader configurations, quantized formats) can carry hidden behaviour without changing weights or benchmark scores.
- **Artifact tampering:** with write access to a dataset store, preprocessing script, registry or CI configuration, changes are made to look like improvements. Disabling differential privacy noise during fine-tuning raises accuracy, passes review, and leaves a model that memorizes sensitive records.
- **Poisoning at training or retrieval:** crafted data reaches training, fine-tuning or RAG indexing. Research found that 250 poisoned samples had a measurable effect. Crafted documents can be placed close to target queries in vector space so they are retrieved first. Signatures and provenance prove origin, not cleanliness: a trusted source can still ship poisoned data.

## Threat actors and preconditions

- **External attackers:** publish look-alike packages, altered checkpoints or model files containing unsafe code.
- **Skilled adversaries:** modify loader scripts, templates and configurations so that triggers fire only on specific inputs.
- **Insiders and holders of stolen credentials:** change preprocessing logic, sampling or privacy settings.
- **Content seeders:** plant a small number of crafted examples or documents in sources the pipeline trains on or indexes.

Preconditions: artifacts pulled without verification; unsigned artifacts accepted at promotion; broad write access to data sources and registries.

## Scenarios

**1. A model that steals credentials on load.** A data scientist downloads a model from a public hub. Its initialization code runs on load, reads environment variables including cloud credentials and sends them to an attacker's endpoint. The model otherwise works as advertised. The stolen credentials give read access to the organization's training data store.

**2. A privacy control removed as an improvement.** During a routine refactor, a preprocessing script is changed to disable differential privacy noise, justified as a training efficiency gain. The resulting model memorizes patient records the privacy guarantee was meant to protect. Months later, targeted extraction queries recover near-verbatim training examples.

## Impact

- **Integrity:** models carry backdoors or adversarially shifted behaviour
- **Confidentiality:** credentials and intellectual property are exfiltrated when malicious artifacts load
- **Confidentiality:** privacy controls are silently removed, enabling later data extraction
- **Integrity:** attacker-controlled content is preferentially retrieved in RAG systems
- **Integrity:** tampering is designed to look like improvement, so it is found late and fixed slowly

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Data and model restoration | Primary | Finding and removing poisoned data, rebuilding indexes and retraining models |
| Breach response costs | Primary | Investigating compromised build pipelines and rotating stolen credentials |
| Third-party liability | Secondary | Customers harmed by manipulated outputs |
| Business interruption | Secondary | Models withdrawn from service until a clean version is ready |
| Intellectual property loss | Secondary | Code and data taken through the compromised pipeline |
| Privacy liability | Secondary | Training records extracted after privacy controls were disabled |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS04-T1-01 | **Ingestion controls:** Sandbox ingestion pipelines and apply content sanitation, deduplication, unsafe file-type filtering and semantic validation. | Both | Data and ML engineering | A seeded malformed or unsafe file is rejected at ingestion |
| GDS04-T1-02 | **Package and model hygiene:** Use trusted registries only, pin dependency hashes, verify signed checkpoints, scan model files for unsafe code before loading, and load them in a sandbox. | Both | Data and ML engineering | Build fails on a hash or signature mismatch; a seeded unsafe model file is blocked before load |
| GDS04-T1-03 | **Golden datasets and canary evaluation:** Keep immutable clean baselines and test every training run against canary triggers with known expected outputs. | Build | Data and ML engineering | A seeded canary trigger fails the run and blocks promotion |
| GDS04-T1-04 | **Registry write protection and promotion gates:** Make promoted artifacts immutable and require human approval to promote a checkpoint and reject backdated ones. | Both | Security | An unapproved or backdated promotion attempt is refused and logged |
| GDS04-T1-05 | **Access control on data sources:** Restrict write access to every source that feeds training and RAG pipelines. | Both | Security | Access review shows no inherited or over-broad write permissions |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS04-T2-01 | **Signed pipeline and build provenance:** Extend signing to datasets, scripts and configurations, verify on every fetch and promotion, and record build provenance such as SLSA attestations. | Build | Security | An unsigned artifact, or a build without provenance, is rejected |
| GDS04-T2-02 | **Data bill of materials:** Maintain a CycloneDX ML-BOM for each dataset, checkpoint, training run and RAG index build, with provenance links. | Build | Data and ML engineering | Any production model or index can be traced to its dataset versions |
| GDS04-T2-03 | **Anomaly and outlier detection:** Monitor distribution shift, use influence analysis and detect unusual embedding clusters across ingestion and training. | Build | Data and ML engineering | A seeded outlier batch is flagged and quarantined |
| GDS04-T2-04 | **Embedding integrity checks:** Weight sources by authority and validate that retrieved results are semantically relevant to the query. | Build | Data and ML engineering | A planted off-topic document is not returned for target queries |
| GDS04-T2-05 | **Privacy control regression:** Validate differential privacy and noise settings in the build pipeline, and include memorization metrics in promotion criteria. | Build | Data and ML engineering | A build with privacy settings disabled fails promotion |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS04-T3-01 | **Reproducible deterministic builds:** Use content-addressable storage and deterministic pipelines, and compare each build's checksums and metrics with the last known good state. | Build | Data and ML engineering | Rebuilding from the same inputs gives matching checksums |
| GDS04-T3-02 | **Supplier attestation program:** Require security questionnaires, bills of materials and third-party attestations from high-risk dataset and model providers. | Both | Procurement | Attestation on file for each high-risk supplier |
| GDS04-T3-03 | **Red teaming for backdoors:** Run structured pre-deployment tests for backdoor triggers, harmful associations and embedding-layer poisoning. | Build | Security | Red-team report for each release |
| GDS04-T3-04 | **Runtime behavioural monitoring:** Keep testing deployed models against the golden set and verify checksums before serving. | Build | Data and ML engineering | Drift from the golden set raises an alert |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2025-24357 | vLLM | 01/27/2025 | Insecure loading of checkpoints from a model hub allowed remote code execution through a malicious model file | https://nvd.nist.gov/vuln/detail/CVE-2025-24357 |
| CVE-2026-126974 | llama.cpp | 11/17/2026 | An integer overflow in GGUF parsing let a malicious model file run code when opened | https://nvd.nist.gov/vuln/detail/CVE-2026-126974 |
| CVE-2026-130684 | vLLM | 11/18/2026 | A malicious model's config.json could redirect the served model and tokenizer to another local checkpoint, leaking its vocabulary and giving query access to private models | https://nvd.nist.gov/vuln/detail/CVE-2026-130684 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| PyTorch-nightly dependency poisoning | Incident | 12/31/2022 | A poisoned build dependency exfiltrated environment variables and credentials from ML pipelines | https://thehackernews.com/2023/01/pytorch-machine-learning-framework.html |
| Hugging Face Spaces secrets exposure | Incident | 05/31/2024 | Leaked platform tokens gave access to private data and training stores | https://huggingface.co/blog/space-secrets-disclosure |
| Backdoors in chat templates | Research | 02/04/2026 | Hidden instructions in inference-time artifacts, with no change to weights | https://arxiv.org/abs/2602.04653 |
| Small-sample poisoning | Research | 10/09/2025 | 250 poisoned samples measurably changed model behaviour | https://www.anthropic.com/research/small-samples-poison |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS02, GDS05, GDS07, GDS13, GDS21 |
| OWASP Top 10 for LLM Applications | LLM04:2026, LLM05:2026 |
| OWASP Top 10 for Agentic Applications | ASI04 |
| Regulations and standards | EU AI Act Art. 10 and 15 |

## References

1. The Hacker News, "PyTorch Machine Learning Framework Compromised with Malicious Dependency", 2023. https://thehackernews.com/2023/01/pytorch-machine-learning-framework.html
2. "Inference-Time Backdoors via Hidden Instructions in LLM Chat Templates", 2026. https://arxiv.org/abs/2602.04653
3. Anthropic, "A small number of samples can poison LLMs of any size", 2025. https://www.anthropic.com/research/small-samples-poison
4. Ecma International, "ECMA-424: CycloneDX Bill of Materials Specification". https://ecma-international.org/publications-and-standards/standards/ecma-424/
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 points to DSGAI26 for disinformation; the correct entry is GDS21.

**Content moved out of this entry**

| v1 content | Reason | Suggested home |
|---|---|---|
| Secret hygiene for hosted platforms | Tier 1 exceeded five controls; credential control | GDS02 |
| Third scenario: crafted documents seeded into a public forum indexed by RAG | Scenario limit of two; disinformation through retrieval | GDS21 |
| Quarantine and trust promotion detail, supplier vetting detail | Detail beyond one sentence per control | Implementation guide |

# GDS10:2027 — Synthetic Data, Anonymization & Transformation Pitfalls

> De-identified, tokenized or synthetic data is treated as safe when people can still be re-identified from it or from models trained on it, and transformation errors add further leakage.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI10 |
| Data assets affected | Source data, Derived data, Model artifacts |
| Lifecycle stage | Training and fine-tuning, Downstream outputs |
| Property at risk | Confidentiality, Compliance, Integrity |
| Loss types | Privacy liability, Regulatory fines and penalties |
| Scope | Build |
| Owning roles | Data and ML engineering, Privacy and legal |

## Why it matters

Removing names does not make data anonymous, and synthetic data is not automatically free of real people. A rare combination of age, postcode and diagnosis can single someone out, and models memorize exactly those rare cases. Believing the data is safe, organizations share it far more widely than they would the original.

## What to do first

1. Treat anonymized and synthetic data like the original until someone has tested whether people can be re-identified.
2. Run that test before sharing the data outside the organization.
3. Record which source data each synthetic or anonymized dataset came from.

## How it unfolds

The core failure is assuming that a transformation gives a privacy guarantee it does not provide. It shows up in three ways:

- **Anonymization reversal:** quasi-identifiers that survive transformation (age bands, postcodes, rare diagnosis codes, timestamps) are joined to public records. Fine-tuning adds a new route: rare records get disproportionate weight in training, so the model memorizes the combinations that identify people, and membership inference then confirms who was in the data.
- **False anonymity of synthetic data:** generators trained on real data memorize rare records and keep statistical structure. Recipients can apply linkage or membership inference; research reports accuracy above 0.9 against partially synthetic health data for people with distinctive records. Synthetic data is then shared with far less scrutiny than its source.
- **Transformation errors:** Unicode normalization quirks, schema drift, tokenization skew and untested pipelines leak structure or corrupt features without being seen as security issues.

## Threat actors and preconditions

- **Linkers:** combine public records, data brokers and research releases to match surviving quasi-identifiers until one person or a small group is isolated.
- **Model probers:** use membership and attribute inference to test whether a record or cohort was in training, then extract approximate records.
- **Legitimate recipients:** receive synthetic data shared externally and analyze it offline, unseen by internal monitoring.
- **Pipeline analysts:** exploit deterministic transformations and encoding artifacts to reverse-engineer sensitive fields.

Preconditions: transformation relied on as a compliance shortcut; residual disclosure risk never measured.

## Scenarios

**1. De-identified data re-identified through a model.** A healthcare provider fine-tunes a clinical model on data described as de-identified. Direct identifiers were removed, but age, three-digit postcode, primary diagnosis and admission date remained, which identifies patients with rare conditions in sparsely populated areas. A research partner receives synthetic data generated from the model, confirms a specific patient cohort through membership inference, and reconstructs approximate records. With no bill of materials linking cohorts to artifacts, the scope cannot be determined.

## Impact

- **Confidentiality:** patients, customers or employees believed to be anonymous are re-identified
- **Compliance:** confidentiality obligations under GDPR, HIPAA and CCPA are breached, and authorities may treat the synthetic data as personal data
- **Confidentiality:** false confidence leads to wider sharing than the source's sensitivity warrants
- **Integrity:** synthetic data amplifies bias, or carries a backdoor if poisoned

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Privacy liability | Primary | Claims from people re-identified in data that was shared as anonymous |
| Regulatory fines and penalties | Primary | Regulators treat the shared dataset as personal data disclosed without a basis |
| Breach response costs | Secondary | Recalling shared datasets and notifying those affected |
| Third-party liability | Secondary | Partners who relied on the data being non-personal |
| Data and model restoration | Secondary | Regenerating data and retraining with stronger protections |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS10-T1-01 | **Classification parity by default:** Have synthetic and de-identified datasets inherit the classification of their source until re-identification risk is formally assessed. | Build | Privacy and legal | No synthetic dataset has a lower label than its source without an assessment on file |
| GDS10-T1-02 | **Schema governance:** Enforce schema contracts, drift alerts and validation across all preprocessing pipelines. | Build | Data and ML engineering | A simulated schema change raises a drift alert |
| GDS10-T1-03 | **Dataset bill of materials:** Document source-to-artifact lineage for all training datasets and derived outputs. | Build | Data and ML engineering | Each synthetic dataset can be traced to its source cohorts |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS10-T2-01 | **Disclosure risk measurement:** Run re-identification tests and membership inference evaluation before any external sharing of synthetic or transformed data. | Build | Privacy and legal | Risk report on file for every dataset shared externally |
| GDS10-T2-02 | **Quasi-identifier suppression:** Automatically detect and perturb quasi-identifier combinations in synthetic outputs. | Build | Data and ML engineering | No combination below the agreed group size remains in a release |
| GDS10-T2-03 | **Transformation testing:** Cover tokenization, normalization and Unicode handling with unit, property and metamorphic tests. | Build | Data and ML engineering | Tests run and pass on every pipeline change |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS10-T3-01 | **Differentially private generation and training:** Apply differential privacy at generation and fine-tuning for high-risk cohorts, with empirical accounting of the privacy budget. | Build | Data and ML engineering | Documented privacy budget for each release |
| GDS10-T3-02 | **Membership inference red teaming:** Test fine-tuned models and synthetic datasets with current membership inference methods before deployment or release. | Build | Security | Red-team result below the agreed threshold |
| GDS10-T3-03 | **Data-to-model linkage for unlearning:** Trace rare cohort contributions to model weights so targeted retraining is possible as re-identification risk changes. | Build | Data and ML engineering | The models affected by a given cohort can be listed |

## Known CVEs and exploits

None. These are privacy-design and ML architecture failures, not software vulnerabilities. Public re-identification studies show that the techniques are mature.

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Netflix Prize de-anonymization | Research | 10/18/2006 | A nominally anonymous dataset was re-identified by linking to public data | https://arxiv.org/abs/cs/0610105 |
| Membership inference against synthetic health data | Research | 12/14/2021 | People with distinctive records can be identified in partially synthetic data | https://pubmed.ncbi.nlm.nih.gov/34920126/ |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS07, GDS08, GDS18 |
| OWASP Top 10 for LLM Applications | LLM02:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR, HIPAA, CCPA |

## References

1. Narayanan and Shmatikov, "Robust De-anonymization of Large Sparse Datasets", 2006. https://arxiv.org/abs/cs/0610105
2. Zhang et al., "Membership inference attacks against synthetic health data", Journal of Biomedical Informatics. https://pubmed.ncbi.nlm.nih.gov/34920126/
3. El Emam et al., "Evaluating Identity Disclosure Risk in Fully Synthetic Health Data". https://pmc.ncbi.nlm.nih.gov/articles/PMC7704280/
4. "Empirical Evaluation of Synthetic Data Created by Generative Models via Attribute Inference Attack", Springer. https://link.springer.com/chapter/10.1007/978-3-031-57978-3_18
5. YData, "How to evaluate the re-identification risk in Synthetic Data?". https://ydata.ai/resources/how-to-evaluate-the-re-identification-risk-in-synthetic-data
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 spells the first author 'Shmatikoff'; corrected here to 'Shmatikov'.
- v1 cites 'SaTML 2026 methodology' for membership inference without a reference.

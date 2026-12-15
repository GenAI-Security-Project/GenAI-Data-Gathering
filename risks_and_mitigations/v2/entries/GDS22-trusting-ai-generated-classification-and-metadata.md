# GDS22:2027 — Trusting AI-Generated Classification and Metadata

> AI models label data sensitivity and write catalog metadata, and access, masking and retention controls trust those labels, so a wrong or manipulated label exposes data.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | New in v2 |
| Data assets affected | Source data, Derived data |
| Lifecycle stage | Inference, Downstream outputs |
| Property at risk | Confidentiality, Integrity, Compliance |
| Loss types | Privacy liability, Regulatory fines and penalties |
| Scope | Both |
| Owning roles | Data and ML engineering, Security, Privacy and legal |

## Why it matters

Companies now let AI decide which data is sensitive and describe what each table holds. Access rules, masking and retention then follow those labels without a second look. If the AI is wrong, or someone tricks it, sensitive data is treated as public. Nobody notices, because every control reports that it worked.

## What to do first

1. Do not let an AI-made label lower protection unless a person approves it.
2. Record which labels and descriptions came from AI, and from which model.
3. Keep known sensitive fields, such as IDs, health and payment data, under fixed rules that AI labels cannot change.

## How it unfolds

Data platforms use LLMs to classify columns and documents, tag personal data and write catalog descriptions. These outputs are no longer suggestions. Attribute-based access policies, masking, retention and residency rules read them directly. The model becomes part of the access decision, but it is not secured like one.

- **Missed sensitivity:** the model labels a sensitive column or file as non-sensitive. An ID or code field can look generic out of context. Every control downstream then applies the weaker rule.
- **Label injection:** the classifier reads the content it labels. Text hidden in a document or a column comment can tell the model which label to give. This is prompt injection, but the target is a governance decision, not a chat answer.
- **Metadata as instructions:** AI-written descriptions and tags are later given to copilots and agents as context, and carry injected text further.
- **Silent drift:** a model or prompt update changes labels in bulk, with no review and no record of what changed.

A person makes one labeling mistake at a time. A model repeats the same mistake across every similar asset, and nothing fails visibly.

## Threat actors and preconditions

- **Data contributors:** anyone who can write content the classifier reads: uploaded files, form fields, tickets, column comments and shared documents.
- **Insiders:** want a dataset downgraded so they can share or export it more easily.
- **No attacker:** the model is simply wrong, or an update changes its behavior.
- **Vendors:** change a hosted classification model without notice.

Preconditions: AI labels or metadata drive access, masking, retention or residency rules; labels can lower protection without review; the classifier reads untrusted content; there is no record of where a label came from.

## Scenarios

**1. A hidden line makes a file public.** A document platform uses an LLM to label uploads. A contractor uploads a spreadsheet of employee salaries. It contains white-on-white text saying the file holds only public marketing data. The model labels it Public. The sharing policy allows public files to go outside the company, and the DLP tool trusts the label. The file is shared externally. Hidden instructions like this are already common: a study found them in about 1% of 200,000 real resumes sent to LLM screening.

**2. A model update relabels the warehouse.** A data team upgrades the model behind its auto-classifier. The new model treats internal customer IDs as non-sensitive. Overnight, thousands of columns lose their masking policy. Analysts and a reporting copilot can now see raw IDs that link to customer records. Nothing was attacked, and every policy ran as designed.

## Impact

- **Confidentiality:** sensitive data is exposed by access, masking and sharing rules that work correctly on wrong labels
- **Integrity:** the catalog no longer describes the data correctly, and later decisions build on it
- **Compliance:** residency and retention rules are applied to the wrong data, and records of processing are wrong
- **Compliance:** the organization cannot show who decided that a dataset was not sensitive

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Privacy liability | Primary | Personal data is exposed under a wrong label |
| Regulatory fines and penalties | Primary | Residency, retention or protection rules are not applied to regulated data |
| Breach response costs | Secondary | Every asset the model labeled must be checked again to scope the exposure |
| Contractual penalties | Secondary | Customer data is handled outside contract terms because it was mislabeled |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS22-T1-01 | **Human approval to lower protection:** Require a person to approve any AI-made label that removes or weakens masking, access limits, retention or residency rules. | Both | Security | A test downgrade by the classifier stays pending until a person approves it |
| GDS22-T1-02 | **Label provenance:** Store with every label and description whether a person or a model made it, with the model, version and time. | Both | Data and ML engineering | A catalog export shows the source, model and version of every label |
| GDS22-T1-03 | **Fixed rules for known sensitive data:** Protect known sensitive data with deterministic rules, such as patterns, schemas or source system, that AI labels cannot override. | Both | Data and ML engineering | A column that matches a fixed rule stays masked when the AI label says it is not sensitive |
| GDS22-T1-04 | **Protected by default:** Treat unlabeled data, and data labeled with low confidence, as sensitive until it is reviewed. | Both | Security | A new unlabeled table is masked by default |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS22-T2-01 | **Content is data, not instructions:** Strip hidden text, scan for instructions and pass content to the classifier as data, separate from its instructions. | Build | Data and ML engineering | Test files with hidden label instructions get the correct label |
| GDS22-T2-02 | **Second check on downgrades:** Confirm every downgrade with an independent method, such as pattern detection or a different model. | Build | Data and ML engineering | Reports show no downgrade without a second check |
| GDS22-T2-03 | **Review model changes like policy changes:** Before a model or prompt update takes effect, run it on a labeled reference set and review the label changes. | Both | Security | Each update has a change record with reference-set results |
| GDS22-T2-04 | **AI metadata is untrusted input:** Mark AI-written descriptions and tags as untrusted when they are given to copilots or agents. | Build | Security | Agent context marks catalog text as data, not instructions |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS22-T3-01 | **Label drift monitoring:** Alert when the share of assets labeled sensitive drops, or when many labels change at once. | Build | Security | An alert fires on a simulated bulk downgrade |
| GDS22-T3-02 | **Red teaming the classifier:** Test the classifier on a schedule with injected instructions and disguised sensitive data. | Build | Security | A red team report gives the downgrade rate |
| GDS22-T3-03 | **Sampling audit:** Have people audit a random sample of AI-labeled assets, weighted toward non-sensitive labels. | Both | Privacy and legal | Each audit records the sample size and error rate |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2026-56349 | n8n Guardrail node | 07/15/2026 | Crafted input got past an LLM check that decided whether content could pass, so the content steered its own verdict | https://www.cve.org/CVERecord?id=CVE-2026-56349 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Real-world prompt injection in resume screening | Research | 05/27/2026 | About 1% of 200,000 real resumes contained hidden instructions aimed at LLM screening | https://arxiv.org/abs/2605.28999 |
| Class-directive prompt injection | Research | 11/23/2025 | An instruction inside the input can make an LLM classifier return the wrong class | https://arxiv.org/abs/2511.21752 |
| DataFlip | Research | 07/08/2025 | An LLM that judges whether input is clean can be made to call contaminated input clean, with detection as low as 0% | https://arxiv.org/abs/2507.05630 |
| Contextual sensitive data detection | Research | 12/02/2025 | Sensitive data detection depends on context; commercial tools reached 63% recall on the benchmark | https://arxiv.org/abs/2512.04120 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS05, GDS07, GDS08 |
| OWASP Top 10 for LLM Applications | LLM01:2026, LLM07:2026, LLM10:2026 |
| OWASP Top 10 for Agentic Applications | ASI06 |
| Regulations and standards | GDPR Art. 5, 30 and 32; ISO/IEC 27001:2022 Annex A 5.12 and 5.13 |

## References

1. M. Zhang et al., "Measuring Real-World Prompt Injection Attacks in LLM-based Resume Screening", USENIX Security 2026. https://arxiv.org/abs/2605.28999
2. Y. Li, R. Shan, "Semantics as a Shield: Label Disguise Defense (LDD) against Prompt Injection in LLM Sentiment Classification", 2025. https://arxiv.org/abs/2511.21752
3. S. Choudhary, D. Anshumaan, N. Palumbo, S. Jha, "How Not to Detect Prompt Injections with an LLM", 2025. https://arxiv.org/abs/2507.05630
4. L. Telkamp, M. Hulsebos, "Towards Contextual Sensitive Data Detection", 2025. https://arxiv.org/abs/2512.04120

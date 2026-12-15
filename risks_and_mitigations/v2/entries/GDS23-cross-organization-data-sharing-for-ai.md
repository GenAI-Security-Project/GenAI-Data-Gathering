# GDS23:2027 — Cross-Organization Data Sharing for AI Use

> Data shared with another organization is trained into models, embedded into indexes or read by agents there, so expiry, revocation and reclassification no longer reach it.

## Profile

| Field | Value |
|---|---|
| List status | Proposed new entry; number provisional until the list is locked |
| v1 reference | New in v2 |
| Data assets affected | Source data, Derived data |
| Lifecycle stage | Training and fine-tuning, Retrieval (RAG), Agent memory |
| Property at risk | Confidentiality, Compliance |
| Loss types | Regulatory fines and penalties, Contractual penalties |
| Scope | Both |
| Owning roles | Privacy and legal, Data and ML engineering, Security |

## Why it matters

Companies share live data with partners, vendors and affiliates. In the past, ending a grant ended the risk. Now the recipient may train a model, build an index or give an agent access to that data. Revoking the grant stops new reads, but what the AI already learned stays on the other side.

## What to do first

1. Give every external data-sharing grant an owner, a purpose and an end date.
2. State in each agreement whether shared data may be used for AI training, indexing or agent access.
3. Include grants to other organizations in your regular access reviews.

## How it unfolds

Data-sharing grants, clean rooms and partner APIs make it easy to give another organization live access to a dataset. Recipients now feed that data into AI systems: they fine-tune models, build retrieval indexes and connect agents.

- **Grants without an end:** external grants often have no expiry and no internal owner. They are not part of entitlement reviews, so nobody checks them.
- **Reclassification does not travel:** the provider marks a field as sensitive, and internal policies update. The external grant on the same data does not change.
- **Revocation stops at the boundary:** revoking a grant stops new reads. Models, indexes and agent memories built from the data stay in place. Machine unlearning does not reliably remove it, so deleting the model is often the only sure fix.
- **Wider scope than intended:** grants or the credentials behind them can reach more than the shared tables.
- **Further spread:** the recipient passes data or derived models on to other parties.

The provider stays accountable for data it can no longer see or recall.

## Threat actors and preconditions

- **No attacker:** a recipient's team uses shared data for AI as a normal step. The grant ends, and the model stays.
- **Recipients beyond purpose:** a partner uses shared data to train models the agreement did not cover.
- **Downstream parties:** receive data or derived models from the recipient, with no link back to the provider.
- **External attackers:** abuse long-lived share credentials or grants wider than intended.

Preconditions: external grants without an end date or a stated purpose; external grants outside access reviews; recipients can copy data; agreements that do not cover AI use or derived artifacts; reclassification that does not trigger a review of external grants.

## Scenarios

**1. The grant ends, the model stays.** A retailer shares sales and loyalty data with a marketing partner through a data-sharing grant with no end date. The partner fine-tunes a customer model on it and builds a retrieval index for its assistant. Two years later the contract ends, and the retailer revokes the grant. The model and the index stay in production at the partner. They keep answering questions about the retailer's customers.

**2. The field becomes restricted, the share does not.** A bank shares transaction data with a fraud-analytics vendor. After a regulatory change, the bank classifies one column as restricted. Internal masking updates the same day. The external grant is not in the review, so the vendor's nightly job keeps loading the column into an embedding index used by its agents. Nothing was attacked.

## Impact

- **Confidentiality:** data the provider has revoked or restricted stays available through models, indexes and agents it does not control
- **Compliance:** erasure, purpose limitation and transfer rules cannot be met for data held in another organization's AI systems
- **Compliance:** the provider cannot show where shared data went or prove that it was deleted
- **Confidentiality:** credentials or grants wider than intended expose data that was never meant to be shared

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Regulatory fines and penalties | Primary | Erasure or purpose rules are breached through data held in a recipient's models |
| Contractual penalties | Primary | Shared data is used for AI purposes outside the agreement |
| Privacy liability | Secondary | Personal data stays in models after the grant that allowed its use has ended |
| Business interruption | Secondary | A recipient must delete or retrain models built on data it should not hold |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS23-T1-01 | **Owner, purpose and end date on every external grant:** Record for each grant to another organization who owns it, what it is for and when it ends. | Both | Data and ML engineering | The grant inventory shows no external grant without an end date |
| GDS23-T1-02 | **External grants in access reviews:** Review grants to other organizations in the same cycle as internal access. | Both | Security | The last review lists every external grant and its decision |
| GDS23-T1-03 | **Reclassification triggers a grant review:** When shared data is classified as more sensitive, suspend or review every external grant on it. | Build | Data and ML engineering | A test reclassification suspends the matching external grant |
| GDS23-T1-04 | **AI use and deletion terms in agreements:** State whether shared data may be used for training, fine-tuning, indexing or agent access, and require deletion of derived models, indexes and memories when the grant ends. | Both | Privacy and legal | The sharing agreement template contains both clauses |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS23-T2-01 | **Share minimal views, scope credentials tightly:** Share purpose-specific views instead of raw tables, and scope credentials to the shared objects only. | Build | Security | A recipient credential cannot read an unshared table in a test |
| GDS23-T2-02 | **Short-lived share credentials:** Issue share credentials with an expiry and rotate them. | Build | Security | No active share credential lacks an expiry |
| GDS23-T2-03 | **Derived artifact record at the recipient:** Record which models, indexes and agent memories were built from each shared dataset. | Both | Data and ML engineering | The recipient can list the artifacts built from a named dataset |
| GDS23-T2-04 | **Deletion attestation:** When a grant ends, collect the recipient's written confirmation that the data and its derived artifacts are deleted. | Both | Privacy and legal | Each ended grant has a deletion attestation on file |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS23-T3-01 | **Compute to data:** Run partner AI workloads in an environment the provider controls, so trained models and indexes stay inside its boundary. | Build | Data and ML engineering | Partner training jobs run only in the provider's environment |
| GDS23-T3-02 | **External usage monitoring:** Alert on recipient query patterns that suggest bulk copying or training, such as full-table reads at a steady rate. | Build | Security | An alert fires on a simulated bulk extraction |
| GDS23-T3-03 | **Canary records:** Add unique, harmless records to shared data and test recipient models and outputs for them. | Build | Security | Canary checks run for each partner on a schedule |

## Known CVEs and exploits

| CVE | Product | Year | What it shows | Link |
|---|---|---|---|---|
| CVE-2026-134819 | Delta Sharing reference server | 2026 | Share recipients could get storage credentials that read every table in the container, including tables never shared with them | https://www.cve.org/CVERecord?id=CVE-2026-134819 |

## Incidents and research

| Name | Type | Year | What it shows | Link |
|---|---|---|---|---|
| FTC order against Avast and Jumpshot | Incident | 2024 | Browsing data passed to a subsidiary and sold to more than 100 customers. The order requires deleting models built from it and telling third parties to delete the data and their models | https://www.ftc.gov/news-events/news/press-releases/2024/06/ftc-finalizes-order-avast-banning-it-selling-or-licensing-web-browsing-data-advertising-requiring-it |
| Machine unlearning does not do what you think | Research | 2024 | Removing specific data from a trained generative model is not reliable with current methods | https://arxiv.org/abs/2412.06966 |
| Machine unlearning fails to remove data poisoning | Research | 2025 | Practical unlearning methods failed to remove the effects of poisoned training data, in image classifiers and LLMs | https://arxiv.org/abs/2406.17216 |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS04, GDS07, GDS08, GDS10, GDS18 |
| OWASP Top 10 for LLM Applications | LLM02:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR Art. 5, 17 and 28; ISO/IEC 27001:2022 Annex A 5.14 and 5.20 |

## References

1. CVE-2026-134819, "Delta Sharing Server 1.4.0 before 1.5.0 Incorrect Permission Assignment via Azure SAS Tokens", 2026. https://www.cve.org/CVERecord?id=CVE-2026-134819
2. Federal Trade Commission, "FTC Finalizes Order with Avast Banning it from Selling or Licensing Web Browsing Data for Advertising and Requiring it to Pay $16.5 Million", 2024. https://www.ftc.gov/news-events/news/press-releases/2024/06/ftc-finalizes-order-avast-banning-it-selling-or-licensing-web-browsing-data-advertising-requiring-it
3. A. F. Cooper et al., "Machine Unlearning Doesn't Do What You Think: Lessons for Generative AI Policy and Research", 2024. https://arxiv.org/abs/2412.06966
4. M. Pawelczyk et al., "Machine Unlearning Fails to Remove Data Poisoning Attacks", ICLR 2025. https://arxiv.org/abs/2406.17216

---

## Conversion notes (delete before publishing)

- New entry proposed for v2; not converted from v1.
- Why GenAI-specific: revoking a grant used to end the exposure. Once shared data is trained into a model, embedded or read into agent memory, revocation no longer reaches it.
- Boundary with GDS07: GDS07 covers lifecycle and lineage inside one organization. This entry covers data after it crosses to another organization.
- Boundary with GDS22: GDS22 covers AI-made labels that are wrong. This entry covers correct labels that do not reach external grants.
- Boundary with GDS10: GDS10 covers false anonymization guarantees in shared data. This entry covers any shared data, anonymized or not.
- LLM02:2026 is Sensitive Information Disclosure in the renumbered 2026 list. No Agentic Top 10 entry covers cross-organization sharing.

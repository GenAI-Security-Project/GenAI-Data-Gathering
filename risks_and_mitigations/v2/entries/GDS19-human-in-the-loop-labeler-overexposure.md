# GDS19:2027 — Human-in-the-Loop & Labeler Overexposure

> Human annotators and reviewers, often at outside vendors, see raw prompts, completions and internal documents at scale, and can leak them or have them stolen from their devices.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI19 |
| Data assets affected | Runtime data, Source data |
| Lifecycle stage | Training and fine-tuning |
| Property at risk | Confidentiality, Compliance |
| Loss types | Privacy liability, Reputational harm |
| Scope | Both |
| Owning roles | Data and ML engineering, Procurement, Privacy and legal |

## Why it matters

Improving an AI system often means people reading real conversations and documents to rate or label them. Those people are frequently contractors or crowd workers using their own devices. Customers do not expect strangers to read their chats, and one careless or dishonest worker, or one infected laptop, is enough for a leak.

## What to do first

1. Remove names, account numbers and other identifiers before sending anything for labeling.
2. Put security requirements into the labeling vendor's contract before sharing any data.
3. Keep a record of which reviewer saw which item.

## How it unfolds

Reinforcement learning from human feedback, safety fine-tuning and quality review all put data in front of people.

- **Raw data to humans:** labelers receive raw prompts, completions, internal documents or conversation transcripts.
- **Outsourcing:** tasks go to vendors or crowd platforms with weak controls.
- **Exfiltration and compromise:** labelers can screenshot or copy sensitive data, and their devices can be compromised.
- **Weak pseudonymization:** identifiers are often left in, or removed badly.

## Threat actors and preconditions

- **Labelers and reviewers:** exposed to full records, they may leak content deliberately or by accident.
- **Endpoint attackers:** infect reviewer devices with malware that copies task data.
- **Account compromisers:** take over reviewer accounts, which can reach datasets beyond anything production users see.
- **Vendor infiltrators:** gain access to annotation platforms or vendor environments.

The attack vector is human visibility, not model behaviour.

## Scenarios

**1. Support chats sent to a labeling vendor.** A company exports thousands of support chats containing health information and internal troubleshooting runbooks to a labeling vendor, to classify tone and resolution quality. Labelers see full names, account numbers and system URLs. One worker takes a sample for side work. Another's laptop is infected with malware that silently copies task data.

## Impact

- **Confidentiality:** sensitive user and enterprise data is exposed to large, poorly controlled groups of people
- **Compliance:** reputational and regulatory risk arises when people learn their private conversations were manually reviewed
- **Confidentiality:** insiders target high-value conversations or documents for exfiltration

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Privacy liability | Primary | Personal and health data seen or taken by reviewers |
| Reputational harm | Primary | Customers learn that people read conversations they believed were private |
| Breach response costs | Secondary | Investigating exposure across a vendor's workforce and devices |
| Regulatory fines and penalties | Secondary | Sharing with a vendor without adequate safeguards or transparency |
| Intellectual property loss | Secondary | Internal runbooks and documents copied by reviewers |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS19-T1-01 | **Data minimization for labeling:** Redact direct identifiers and mask or tokenize high-risk fields before export, and give labelers only the fields the task needs. | Build | Data and ML engineering | Sampled labeling exports contain no direct identifiers |
| GDS19-T1-02 | **Vendor security requirements:** Contract labeling vendors and crowd platforms to device controls, endpoint monitoring, confidentiality, regional restrictions and incident notification before sharing sensitive data. | Buy | Procurement | Signed requirements on file for each vendor |
| GDS19-T1-03 | **Audit trails per sample and reviewer:** Link every task to the reviewer who accessed it, with timestamps, and apply source-level retention and deletion to labeling exports. | Both | Data and ML engineering | The reviewer for any sampled item can be identified |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS19-T2-01 | **Tiered reviewer access:** Restrict tasks involving health data, financial data, internal documents or runbooks to a small vetted pool under enhanced controls, not general crowd platforms. | Build | Data and ML engineering | Sensitive-tier tasks are assigned only to the vetted pool |
| GDS19-T2-02 | **Task partitioning:** Structure workflows so that no single labeler sees all sensitive fields together. | Build | Data and ML engineering | No work item contains name, identifier and content together |
| GDS19-T2-03 | **Endpoint and session monitoring:** Require monitoring that detects screenshots, bulk copying and unauthorized transfer during task sessions, and verify it through audits. | Buy | Procurement | Periodic vendor audit confirms monitoring is active |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS19-T3-01 | **Synthetic or perturbed data:** Where a task does not need the exact source text, substitute synthetic or heavily perturbed data. | Build | Data and ML engineering | Tone and intent tasks run on substituted data only |
| GDS19-T3-02 | **Differential privacy for reward signals:** Apply label differential privacy in feedback and reward model training, so that labeler feedback cannot be traced to specific sensitive inputs. | Build | Data and ML engineering | Documented privacy parameters for reward model training |
| GDS19-T3-03 | **Labeling pipeline privacy audits:** Review active labeling pipelines periodically to confirm that minimization, partitioning and vendor controls still hold as tasks change. | Build | Privacy and legal | Audit record for each active pipeline at the agreed interval |

## Known CVEs and exploits

None. This is a people-and-process exposure. Documented industry cases show sensitive chats and internal content used for feedback training or quality review without sufficient minimization.

## Incidents and research

None recorded in v1.

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS03, GDS07, GDS15 |
| OWASP Top 10 for LLM Applications | LLM02:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR Art. 28, HIPAA |

## References

1. Ray Chowdhury et al., "Differentially Private Reward Estimation with Preference Feedback". https://arxiv.org/abs/2310.19733
2. Wu et al., "Offline and Online KL-Regularized RLHF under Differential Privacy". https://openreview.net/pdf?id=oFRYuSvlAe
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 refers to multiple documented industry cases without naming any; specific incidents should be added.

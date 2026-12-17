# GenAI Data Security Risks and Mitigations v2

> **Work in progress.** Everything in this folder is a draft. Entry numbers are provisional until the list is locked in February 2027. The current published version is [v1.0 (March 2026)](https://genai.owasp.org).

v2 is the next iteration of the OWASP GenAI Data Security Risks and Mitigations. It rewrites all 21 risks from v1 into one common structure, adds new risks, and ranks them by an open community vote cross-checked against reported incidents. The result is one full reference list, with a short Top 10 edition drawn from it for smaller organizations and decision-makers.

## What is in this folder

| Path | What it is |
|---|---|
| [`GDS-v2-overview.md`](GDS-v2-overview.md) | The overview: what changes from v1, the scope statement, the ranking method, the roadmap |
| [`GDS-v2-entry-template.md`](GDS-v2-entry-template.md) | The blank template every entry follows |
| [`GDS-v2-diagram-standard.md`](diagrams/GDS-v2-diagram-standard.md) | The standard for the diagram each entry will carry |
| [`entries/`](entries/) | One Markdown file per risk |
| [`diagrams/`](diagrams/) | The diagram generator, one spec per entry, and the generated images |

## Entries

All entries are drafts converted from v1. Numbers follow v1 for now and will change when the list is ranked.

| Code | Entry | v1 code |
|---|---|---|
| GDS01 | [Sensitive Data Leakage](entries/GDS01-sensitive-data-leakage.md) | DSGAI01 |
| GDS02 | [Agent Identity & Credential Exposure](entries/GDS02-agent-identity-credential-exposure.md) | DSGAI02 |
| GDS03 | [Shadow AI & Unsanctioned Data Flows](entries/GDS03-shadow-ai-unsanctioned-data-flows.md) | DSGAI03 |
| GDS04 | [Data, Model & Artifact Poisoning](entries/GDS04-data-model-artifact-poisoning.md) | DSGAI04 |
| GDS05 | [Data Integrity & Validation Failures](entries/GDS05-data-integrity-validation-failures.md) | DSGAI05 |
| GDS06 | [Tool, Plugin & Agent Data Exchange Risks](entries/GDS06-tool-plugin-agent-data-exchange-risks.md) | DSGAI06 |
| GDS07 | [Data Governance, Lifecycle & Classification for AI Systems](entries/GDS07-data-governance-lifecycle-classification-for-ai-systems.md) | DSGAI07 |
| GDS08 | [Non-Compliance & Regulatory Violations](entries/GDS08-non-compliance-regulatory-violations.md) | DSGAI08 |
| GDS09 | [Multimodal Capture & Cross-Channel Data Leakage](entries/GDS09-multimodal-capture-cross-channel-data-leakage.md) | DSGAI09 |
| GDS10 | [Synthetic Data, Anonymization & Transformation Pitfalls](entries/GDS10-synthetic-data-anonymization-transformation-pitfalls.md) | DSGAI10 |
| GDS11 | [Cross-Context & Multi-User Conversation Bleed](entries/GDS11-cross-context-multi-user-conversation-bleed.md) | DSGAI11 |
| GDS12 | [Unsafe Natural-Language Data Gateways (LLM-to-SQL/Graph)](entries/GDS12-unsafe-natural-language-data-gateways-llm-to-sql-graph.md) | DSGAI12 |
| GDS13 | [Vector Store Platform Data Security](entries/GDS13-vector-store-platform-data-security.md) | DSGAI13 |
| GDS14 | [Excessive Telemetry & Monitoring Leakage](entries/GDS14-excessive-telemetry-monitoring-leakage.md) | DSGAI14 |
| GDS15 | [Over-Broad Context Windows & Prompt Over-Sharing](entries/GDS15-over-broad-context-windows-prompt-over-sharing.md) | DSGAI15 |
| GDS16 | [Endpoint & Browser Assistant Overreach](entries/GDS16-endpoint-browser-assistant-overreach.md) | DSGAI16 |
| GDS17 | [Data Availability & Resilience Failures in AI Pipelines](entries/GDS17-data-availability-resilience-failures-in-ai-pipelines.md) | DSGAI17 |
| GDS18 | [Inference & Data Reconstruction](entries/GDS18-inference-data-reconstruction.md) | DSGAI18 |
| GDS19 | [Human-in-the-Loop & Labeler Overexposure](entries/GDS19-human-in-the-loop-labeler-overexposure.md) | DSGAI19 |
| GDS20 | [Model Exfiltration & IP Replication](entries/GDS20-model-exfiltration-ip-replication.md) | DSGAI20 |
| GDS21 | [Disinformation & Integrity Attacks via Data Poisoning](entries/GDS21-disinformation-integrity-attacks-via-data-poisoning.md) | DSGAI21 |

New entries are numbered from GDS22 as they are accepted.

## What every entry contains

Each entry follows the same structure, in the same order:

1. A one-sentence risk statement and a profile (data assets, lifecycle stage, property at risk, loss types, scope, owning roles)
2. **Why it matters**, in plain language
3. **What to do first**: up to three actions a small organization can take
4. How it unfolds, who can trigger it, and one or two scenarios
5. Impact and **loss types**, in the terms insurers and risk managers use
6. **Mitigations in three tiers** (foundational, hardening, advanced), each control with an ID, scope, owner and a verification check
7. Known CVEs, incidents and research
8. Mappings to the OWASP Top 10 for LLM Applications, the OWASP Top 10 for Agentic Applications, and regulations
9. References

An entry is at most 1,500 words, excluding references.

## Codes

- **Entries:** `GDS##:2027`, for example `GDS01:2027`. GDS stands for GenAI Data Security.
- **Controls:** entry, tier and number, for example `GDS01-T1-03`.
- **After the list is locked:** entries are renumbered by rank. The Top 10 become `GDS01` to `GDS10`. A v1-to-v2 code table will be published with the release.

## How the Top 10 is chosen

| Part | Weight | How |
|---|---|---|
| Community vote | 75% | Open to everyone, one ballot per person. Each voter ranks up to 10 entries; first choice scores 10 points, tenth scores 1. |
| Incident cross-check | 25% | How often each entry appears in the [genai_incidents](https://github.com/emmanuelgjr/genai_incidents) index of publicly reported incidents |

The two scores are put on a common scale and combined. Entries that public incident data cannot measure are placed by the vote alone. Details are in the [overview](GDS-v2-overview.md).

## Timeline

| When | What |
|---|---|
| 1 December 2026 | Work starts; nominations for new entries open |
| 11 January 2027 | Nominations close |
| 2 to 8 February 2027 | Vote |
| 9 February 2027 | List locked; final codes assigned |
| 22 February 2027 | Release of the full list and the Top 10 edition |

## How to contribute

Read the repository's [CONTRIBUTING.md](../../CONTRIBUTING.md) first. Then:

- **Review an entry.** Each draft ends with conversion notes listing what needs checking. The most useful reviews confirm CVEs against their records, replace weak references and test the "What to do first" actions for plain language.
- **Propose a new entry.** Copy [`GDS-v2-entry-template.md`](GDS-v2-entry-template.md) and open a pull request before 11 January 2027. A new entry must be specific to GenAI or agentic systems, cite at least one documented CVE, incident or piece of research, and offer mitigations at all three tiers.
- **Report a problem.** Open an issue naming the entry code.
- **Vote.** The ballot opens on 2 February 2027.

## What to know about the drafts

- **CVEs and references are not yet verified.** Except in GDS01 and GDS16, they are carried over from v1 unchecked.
- **Some content is new and unreviewed.** Loss types, control owners, verification checks, "What to do first" and the framework mappings were added in v2 and need subject-matter review.
- **Do not cite draft codes.** Numbers will change at lock. Until then, cite the v1 code.
- **Diagrams are not included yet.** They are added after the list is locked.

## License and attribution

The entries are derived from *OWASP GenAI Data Security Risks and Mitigations 2026* v1.0, published by the OWASP GenAI Security Project under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Contributions to this folder are made under the same terms. See the repository [LICENSE](../../LICENSE) for the code in this repository.

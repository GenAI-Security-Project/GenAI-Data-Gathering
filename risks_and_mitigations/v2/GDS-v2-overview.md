# OWASP GenAI Data Security Top 10: v2 overview

## What v2 is

v2 is the next iteration of *OWASP GenAI Data Security Risks and Mitigations* v1.0 (March 2026). It is released under a new name: **OWASP GenAI Data Security Top 10**. The name covers both parts of the release: the ranked Top 10, and the full reference list the Top 10 is drawn from.

The work happens in four steps:

1. **Improve every v1 entry.** Each of the 21 entries is taken as it stands and rewritten into one fixed template. Entries are not merged or dropped.
2. **Add new entries.** Risks that v1 does not cover are nominated, drafted in the same template and added to the list. New entries are accepted until 11 January 2027.
3. **Rank.** An open community vote, from 11 to 25 January 2027, ranks all entries, cross-checked against reported incidents.
4. **Lock the list.** The order is fixed, entries are renumbered by rank, and the document is released on 22 February 2027.

The result is one full reference list, with a short Top 10 edition drawn from it for smaller companies and decision-makers.

## Key dates

| Date | What |
|---|---|
| 1 December 2026 | Work starts; nominations for new entries open |
| 11 January 2027 | Nominations close; vote opens |
| 25 January 2027 | Vote closes |
| 26 January 2027 | Scores combined; list locked; entries renumbered by rank |
| 26 January to 8 February 2027 | Heavy deliverables: remaining reviews, diagrams, Top 10 edition |
| 9 to 22 February 2027 | Final release and audit |
| 22 February 2027 | Release of the full list and the Top 10 edition |

## Status at 20 December 2026

- **Template:** locked. [`GDS-v2-entry-template.md`](GDS-v2-entry-template.md) keeps its headings, order and limits until release. The only change since 1 December is the Date column in MM/DD/YYYY for the CVE and incident tables (#147).
- **v1 entries:** all 21 are converted to the template as first drafts, in `entries/`. All are within the size limit.
- **New entries:** one is drafted, `GDS22` (Trusting AI-Generated Classification and Metadata). One more is nominated (see "New entries").
- **Review:** CVEs are checked against their records in GDS01 and GDS16 only. In the other drafts they are carried over from v1 unchecked. The content added in v2 has not had subject-matter review.
- **Diagrams:** the diagram standard is drafted and GDS01 has a diagram. The rest are added after the list is locked.

## Scope statement

This text replaces the v1 note that the document is "intended to serve as an OWASP Top 10 guide".

> **Scope.** This document covers risks to data in generative AI and agentic systems, across the whole lifecycle: training and fine-tuning data, retrieval stores and embeddings, prompts and context, agent memory and credentials, model artifacts, outputs and telemetry. It covers risks that GenAI creates or changes. Data security risks that exist unchanged without GenAI are out of scope.
>
> **Two parts.** The Top 10 is the prioritized view: the ten highest-ranked entries, ranked by an open community vote and cross-checked against publicly reported incidents. The full list is the reference: every entry, in one common structure, with tiered mitigations. The ranking reflects priority at the time of release. An entry outside the Top 10 is still a real risk, and the right priority for any one organization depends on its own systems and data.
>
> **Relationship to other OWASP work.** This document complements, and does not replace or supersede, the OWASP Data Security Top 10, the OWASP Top 10 for LLM Applications or the OWASP Top 10 for Agentic Applications. Those lists rank risks to applications and agents; this one follows the data. Every entry maps to them.

## What "improving an entry" means

Improving an entry has two stages. The first, conversion, is done for all 21 v1 entries. The second, review, is the work of Sprints 2 to 5.

**Conversion (done).** For each v1 entry, the owner:

- moved the content into the template and cut it to the size limit, sending overflow to the companion implementation guide;
- removed the flat mitigation list, keeping the three tiers, and added an owner and a verification check to each control;
- added the new elements: profile, "Why it matters", "What to do first" and loss types;
- separated real CVEs from incidents and research;
- fixed known defects: wrong cross-reference numbers, leftover editorial comments, missing reference sections.

**Review (in progress).** Each draft ends with conversion notes listing what needs checking. For each entry, reviewers:

- check each CVE against its record, replace weak references, and add anything published since March 2026;
- review the content that is new in v2: loss types, control owners, verification checks and mappings;
- test the "What to do first" actions for plain language;
- add a documented incident where v1 recorded none;
- delete the conversion notes once every point is closed.

The first conversion found that two of the five CVEs cited in v1's DSGAI01 were misdescribed or belonged in another entry, so the CVE check matters.

## What changes from v1

| Area | v1 | v2 |
|---|---|---|
| Name | OWASP GenAI Data Security Risks and Mitigations | OWASP GenAI Data Security Top 10 |
| List | 21 entries ordered by data flow | All 21 improved, plus new entries; a ranked Top 10 within the full list |
| Editions | One long document | Full reference list, plus a short Top 10 edition |
| Ranking | None | Open vote (75%) cross-checked against reported incidents (25%) |
| Entry structure | Sections vary between entries | One fixed, locked template with 13 elements |
| Entry size | About 820 to 2,200 words | Maximum 1,500 words, excluding references |
| Loss | Impact described in technical terms | A "Loss types" section ties each risk to the financial losses it causes, chosen from a shared menu of 12 |
| First steps | None | Plain-language "What to do first" in every entry |
| Scenarios | One, sometimes with an alternative | One or two, each titled |
| Mitigations | A flat list, then the same controls again in tiers | Tiers only; each control has an ID, scope, owner and verification check |
| Threat section | "Attacker Capabilities" | "Threat actors and preconditions", covering internal users and agents with no outside attacker |
| CVEs | CVEs, incidents and research in one list | Two lists: checked CVE IDs, then incidents and research |
| Codes | `DSGAI01` to `DSGAI21` | `GDS##:2027`, numbered by rank; each entry records its v1 code |
| Mappings | OWASP LLM Top 10 2025, occasional | LLM Top 10 2026, Agentic Top 10, and regulations and standards, in every entry |
| Diagrams | No common format | One data flow diagram per entry, generated to one standard |

What stays the same:

- **Tiered mitigations:** Tier 1 (foundational) is what a team can ship in one sprint with existing tooling. Tier 2 (hardening) needs architecture changes, new tooling or cross-team work. Tier 3 (advanced) assumes a mature program.
- **Scope labels:** each control is marked Buy, Build or Both.
- **Known CVEs, exploits and references:** kept in every entry.

## Community feedback and how v2 responds

Feedback from the insurance and SME side, received in the initiative channel:

| Feedback | Response in v2 |
|---|---|
| Tie each risk to the kind of loss it causes: data restoration, privacy liability (GDPR, Swiss revDSG), breach response costs, business interruption. | Every entry has a "Loss types" section. Authors pick the best-fitting loss types from a shared menu of 12, which includes the four named in the feedback, and say how the risk causes each. |
| Do both: keep the full list as the reference and add a short Top 10 for SMEs and decision-makers. | v2 produces both editions from the same entries. |
| Rank the Top 10 by how often a risk occurs and how costly it is. | Voters are asked to judge by frequency and cost; incident counts supply an independent check on frequency. |
| Include a plain-language "what to do first" per item. | A required element in every entry; it is the core of the Top 10 edition. |
| Gap: risks from inside the company, where Copilot and agents with broad permissions expose or change data with no outside attacker. | Nominated as a new entry. The threat section of every entry also covers internal actors. |

## New entries

New entries are accepted until **11 January 2027**. To propose one, copy the template, draft the entry and open a pull request. An entry that arrives after that date is held for the next iteration.

A new entry must meet three criteria:

1. The risk is specific to GenAI or agentic systems, not general data security.
2. There is at least one documented CVE, incident or piece of published research.
3. Mitigations can be written at all three tiers.

The project leads check each proposal against the criteria before the vote opens. Only accepted entries go on the ballot.

New entries so far:

- **`GDS22`: Trusting AI-Generated Classification and Metadata (drafted).** AI models label data sensitivity and write catalog metadata, and access, masking and retention controls trust those labels.
- **Over-permissioned internal assistants and agents (working title; nominated, not yet drafted).** Enterprise copilots and agents with broad access expose or change data during normal use, with no attacker involved. v1 touches this in DSGAI01, DSGAI02 and DSGAI16, but has no dedicated entry, and none covers data being changed. It needs a draft by 11 January to be on the ballot.

## The two editions

| Edition | Audience | Content |
|---|---|---|
| Full list | Security, GenAI and data teams, auditors | Every entry in the full template: the Top 10 first, then the rest in rank order |
| Top 10 edition | SMEs, executives, risk managers, insurers | For each of the ten: risk statement, why it matters, loss types, what to do first, and a pointer to the full entry |

## Entry template

The template is locked: [`GDS-v2-entry-template.md`](GDS-v2-entry-template.md). Headings, their order and the limits below do not change before release. The completed example is `entries/GDS01-sensitive-data-leakage.md`.

| # | Element | Limit |
|---|---|---|
| 1 | Header: code, name, one-sentence risk statement | 30 words |
| 2 | Profile: list status, v1 reference, data assets, lifecycle stage, property at risk, loss types, scope, owning roles | Fixed fields |
| 3 | Why it matters | 60 words |
| 4 | What to do first | 3 actions |
| 5 | How it unfolds | 200 words |
| 6 | Threat actors and preconditions | 120 words |
| 7 | Scenarios | 1 to 2, 100 words each |
| 8 | Impact | 5 bullets |
| 9 | Loss types | Up to 6, chosen from the menu |
| 10 | Mitigations in three tiers | 5 controls per tier |
| 11 | Known CVEs, then incidents and research | 5 each |
| 12 | Mappings | Codes only |
| 13 | References | 8 |

**Entry size.** The maximum is 1,500 words, excluding references. The 22 current drafts run from about 870 to 1,410 words; the completed example is the longest, with two scenarios and 13 controls. This is not shorter than the v1 average of about 1,260 words: v2 entries carry more (owners, verification checks, loss types), and the short format is the Top 10 edition.

**Impact and loss types.** Impact states the technical and compliance consequence; Loss types states the financial one.

**Diagram.** Each entry also gets one data flow diagram, in a `## Data flow diagram` section directly after "How it unfolds". The diagram is generated from a spec file, as described in `diagrams/GDS-v2-diagram-standard.md`. It is not one of the 13 template elements and does not count toward the word limit. Diagrams are added after the list is locked, so they carry final codes.

## Loss types

Authors pick the loss types that best fit the entry, instead of filling in every row.

**How to use it in an entry**

- Choose up to six loss types from the menu, strongest first.
- Mark each as Primary (the loss this risk usually causes) or Secondary (it happens in some cases).
- Give one line on how the risk causes it. Leave out loss types that do not apply.
- Use the names exactly as written, so entries can be compared and filtered.

**The menu**

| # | Loss type | What it covers | Typical entries |
|---|---|---|---|
| 1 | Privacy liability | Claims and settlements from people whose personal data was exposed or misused | Leakage, conversation bleed, labeler exposure |
| 2 | Regulatory fines and penalties | Enforcement action and the cost of responding to it, for example under GDPR, Swiss revDSG, HIPAA, CCPA or the EU AI Act | Compliance violations, governance gaps |
| 3 | Breach response costs | Investigation and forensics, notification, legal advice, credit monitoring, credential rotation | Leakage, credential exposure, vector store compromise |
| 4 | Business interruption | Revenue lost and extra cost while an AI system or the data behind it is down or degraded | Availability failures, poisoning |
| 5 | Supplier business interruption | The same loss when the outage or compromise is at a model provider, plugin or data supplier | Shadow AI, tool and plugin risks |
| 6 | Data and model restoration | Recovering or rebuilding data, indexes and embeddings; retraining or re-validating models | Poisoning, integrity failures, resilience failures |
| 7 | Intellectual property loss | Trade secrets, proprietary data or models disclosed or copied, and the competitive advantage lost | Model exfiltration, leakage, shadow AI |
| 8 | Third-party liability | Claims from customers or partners harmed by wrong outputs, wrong actions or a failure to deliver | Poisoning, disinformation, data gateways |
| 9 | Content and media liability | Claims over what the system produced or was trained on: defamation, copyright or licence breaches | Disinformation, training data provenance |
| 10 | Contractual penalties | Service credits, breach-of-contract damages, payment card assessments | Leakage, availability failures, vendor terms |
| 11 | Fraud and extortion | Financial theft, account takeover, ransom or blackmail demands | Credential exposure, endpoint assistants |
| 12 | Reputational harm | Lost customers, lost deals and the cost of rebuilding trust after a public incident | Any entry with public exposure |

If an entry needs a loss type that is not on the menu, the author proposes it to the group and it is added for every entry; there is no free-text "other".

Two cautions:

- **Reputational harm fits almost every entry.** Mark it Primary only where public exposure is the main consequence; otherwise leave it out, or it stops telling readers anything.
- **Wording review.** These names follow common cyber insurance usage. An insurance reviewer should confirm them before the list is locked on 26 January.

## Codes

Confirmed: `GDS##:2027` (GenAI Data Security, release year). The number is the entry's rank.

- **Until the list is locked:** an improved v1 entry carries its v1 number (DSGAI04 becomes `GDS04:2027`), and new entries take the next free number, from `GDS23`. These numbers are provisional. Do not cite them outside the project; cite the v1 code.
- **At lock, 26 January 2027:** entries are renumbered by rank. The Top 10 take `GDS01` to `GDS10`, and the rest follow in rank order.
- **Traceability:** every entry records its v1 code, or "New in v2". A table mapping v1 codes and provisional codes to final codes is published with the release.
- **Controls:** each mitigation has its own ID, such as `GDS03-T1-02` (entry, tier, number). Control IDs are renumbered with their entry at lock.
- **Files and cross-references:** entry files, diagram files and the "Related entries" row of every Mappings table are updated to final codes in Sprint 5.

## Ranking: 75% vote, 25% incident cross-check

The method follows the one used for the OWASP Top 10 for LLM Applications 2026, described in "Incident-Data Robustness Analysis of the OWASP Top 10 for LLM Applications (2026)" (Lambros and Wilson, arXiv 2608.19266). The vote leads; incident data acts as a corrective.

### The vote (75%)

- **Who:** open to everyone. One ballot per person, enforced by signing in with an existing account.
- **When:** 11 to 25 January 2027.
- **Candidates:** every improved v1 entry, and every new entry accepted by 11 January. The candidate list is fixed when the ballot opens.
- **What voters see:** each entry's name, risk statement and "Why it matters", with a link to the draft. Reviews continue during the vote, so voters are asked to judge the risk, not the state of the draft.
- **Ballot:** each voter ranks up to 10 entries, judging by how often the risk occurs and how costly it is. First choice scores 10 points, tenth scores 1.
- **Vote score:** the entry's total points across all ballots.
- **Running totals:** not shown while the ballot is open.

### The incident cross-check (25%)

- **Source:** the `genai_incidents` index, a machine-readable index of publicly disclosed GenAI and agentic incidents, vulnerabilities and red-team findings. Its 31 July 2026 build holds 13,060 records, of which 1,905 are in the curated "landmark" tier.
- **Incident score:** the number of records mapped to each entry, counted on one fixed snapshot of the data.
- **Mapping needed:** the index tags records with OWASP LLM, OWASP Agentic, NIST AI RMF and MITRE ATLAS codes. It has no tags for this document's entries, so each record has to be mapped to a GDS entry before anything can be counted. This is the main piece of work in the method. The initiative group owns the mapping (see the plan below).
- **Quality filter:** the index's own documentation says most labels are assigned by heuristics and that counts are not real-world rates. Count on the reviewed or landmark records, and state which.

### Combining the two

1. Put both scores on a common scale: for each entry, subtract the mean across entries and divide by the standard deviation (a z-score). Incident counts are log-scaled first, so one advisory-heavy entry does not dominate.
2. Combined score = 0.75 × vote z-score + 0.25 × incident z-score.
3. Sort by combined score. The position in that order is the entry's rank and its final number. The first ten are the Top 10.

Rules for edge cases:

- **No incident coverage:** an entry that public incident data cannot capture (for example governance gaps, or a new entry with no mapped records) is placed by its vote alone: its combined score is its vote z-score. The LLM Top 10 analysis did the same for entries its data could not measure.
- **Ties:** the entry listed on more ballots ranks higher; if still tied, the project leads decide.
- **Transparency:** publish the vote totals, incident counts and combined scores with the release.

Two things to expect. The LLM Top 10 analysis found only weak agreement between its expert ranking and its incident data, so the cross-check will move some entries. And an open vote can be skewed by a campaign, which is one reason to keep the 25% check and the sign-in requirement.

### Incident mapping plan

Owner: the initiative group.

The incident counts must be final before anyone sees the vote result, so that the mapping cannot be adjusted to fit it. With the vote now in Sprint 4, the counts are published before the vote closes.

| Step | When | What |
|---|---|---|
| 1 | Sprint 1 | Freeze a snapshot of the index and choose the quality tier |
| 2 | Sprints 2 to 3 | Draft a crosswalk from the index's LLM, Agentic and ATLAS codes to GDS entries; classify records the crosswalk cannot place |
| 3 | Sprint 4, by 18 January | Add entries accepted at the close of nominations; hand-check a sample of the mapping, and mark which entries have no usable coverage |
| 4 | Sprint 4, by 22 January | Publish incident counts per entry, so the numbers are fixed before the vote closes on 25 January |

## How we will do it

Each entry is one document. It moves through five steps: the owner drafts it in the template, a subject-matter expert reviews it within the agreed turnaround, legal reviews it where regulation is involved, an editor checks it against the style guide, and it is published in its batch.

All 21 v1 entries have completed the first step. The batches below are review batches: an entry is published in a batch once its expert, legal and editorial reviews are closed.

### Roadmap, December 2026 to February 2027

| Sprint | Dates | Theme | Roadmap milestones | v2 step |
|---|---|---|---|---|
| 1 | Dec 1 – Dec 14, 2026 | Setup and quick wins | Lock the template, the style guide and the approval turnaround (for example 48 hours for expert review). Publish Batch 1: high-priority, fast-turnaround documents. | Template locked. All 21 v1 entries converted to drafts. Nominations open. Freeze the incident snapshot. |
| 2 | Dec 15 – Dec 28, 2026 | Pre-holiday push | Dec 15–18: front-load expert and legal reviews. Dec 22–23: publish Batch 2. Dec 24–28: light asynchronous preparation. | Review v1 entries. Start the incident mapping. |
| 3 | Dec 29, 2026 – Jan 11, 2027 | Low capacity, asynchronous | Scope reduced by 40–50%. New Year week: solo drafting and research. Jan 4–11: complete reviews and publish Batch 3. | Review v1 entries. Draft new entries. Nominations close and the vote opens Jan 11. |
| 4 | Jan 12 – Jan 25, 2027 | Full-velocity production | Full capacity. Publish Batch 4: core, mid-complexity documents. | Vote runs to Jan 25. Review v1 entries and new entries. Check the incident mapping and publish incident counts. |
| 5 | Jan 26 – Feb 8, 2027 | Heavy deliverables | Publish Batch 5: complex or multi-stakeholder documents. Lock the final scope for the closing sprint. | Jan 26: combine scores, lock the list, renumber by rank. Finish the last reviews, including legal. Generate diagrams. Draft the Top 10 edition. |
| 6 | Feb 9 – Feb 22, 2027 | Final release and audit | Final edits and compliance approvals; publish Batch 6. Cross-link all published documents, run a quality audit, hold the retrospective. | Final edits. Quality audit. Publish the full list and the Top 10 edition as Batch 6 on Feb 22. |

### Batch plan (proposal for the meeting)

| Batch | Sprint | Content | Codes |
|---|---|---|---|
| 1 | 1 | 4 v1 entries that need the least review (GDS01 and GDS16 already have checked CVEs) | Provisional |
| 2 | 2 | 4 v1 entries needing expert review only | Provisional |
| 3 | 3 | 2 v1 entries one reviewer can close alone | Provisional |
| 4 | 4 | 6 v1 entries, plus the first new entries | Provisional |
| 5 | 5 | The last 5 v1 entries, including those needing legal review, plus the remaining new entries | Final |
| 6 | 6 | The locked full list with final codes and diagrams, and the Top 10 edition | Final |

Batches 1 to 4 are published as provisional drafts under provisional codes. Because the list is locked at the start of Sprint 5, Batch 5 is published under final codes, and Batches 1 to 4 are renumbered in the same sprint. Everything becomes final in Batch 6.

### Sprint 5 deliverables

The vote now ends before Sprint 5, so the work that depends on the ranking moves here from Sprint 6:

- combine the scores and publish the ranked order (26 January);
- renumber entries, control IDs, file names and cross-references;
- generate one diagram per entry from its spec;
- assemble the Top 10 edition from the ten highest-ranked entries;
- build the table mapping v1 and provisional codes to final codes;
- close the remaining expert and legal reviews.

### Sprint 6 quality audit

Before release, every entry is checked for:

- every cross-reference resolving to a final v2 code;
- all 13 template elements present, in template order, and within limits;
- the diagram present and carrying the final code;
- CVE IDs checked against their records, and links that work;
- no editorial comments, conversion notes or author checklist left in the text;
- the v1 code recorded, and "List status" set to the Top 10 rank or "Full list".

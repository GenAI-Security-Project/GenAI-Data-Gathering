<!--
OWASP GenAI Data Security Risks and Mitigations v2: entry template

How to use:
- Copy this file and name it GDS##-short-name.md.
- Code: an improved v1 entry keeps its v1 number until the list is locked (DSGAI04 becomes GDS04:2027). A new entry takes the next free number from GDS22. Final numbers are assigned after the vote.
- Replace every [placeholder]. Keep the headings and their order unchanged.
- Stay within the limit noted under each heading. Maximum for the whole entry: 1,500 words, excluding references.
- See GDS01-sensitive-data-leakage.md for a completed example.
- Delete these comments before submitting.
-->

# [GDS##:2027] — [Entry name]

> [One-sentence risk statement: what goes wrong, and to which data. Maximum 30 words.]

## Profile

| Field | Value |
|---|---|
| List status | [Draft / Top 10, rank # / Full list] |
| v1 reference | [DSGAI## / New in v2] |
| Data assets affected | [Source data / Derived data / Model artifacts / Runtime data / Operational exhaust / Agent state] |
| Lifecycle stage | [Training and fine-tuning / Retrieval (RAG) / Tool use / Agent memory / Inference / Telemetry / Downstream outputs] |
| Property at risk | [Confidentiality / Integrity / Availability / Compliance] |
| Loss types | [The loss types marked "Primary" in the Loss types section] |
| Scope | [Buy / Build / Both] |
| Owning roles | [Security / Data and ML engineering / Privacy and legal / Product / Procurement] |

## Why it matters

<!-- Maximum 60 words. Plain language for executives and non-specialists: the business consequence, no jargon. -->

[Text]

## What to do first

<!-- Maximum 3 actions, one line each, in plain language. A small company with no security team should be able to act on them. This section is reused in the Top 10 edition. -->

1. [Action]
2. [Action]
3. [Action]

## How it unfolds

<!-- Maximum 200 words. The GenAI-specific mechanism. Say what makes this different from the equivalent general data security risk. -->

[Text]

## Threat actors and preconditions

<!-- Maximum 120 words. Who can trigger this and what access or conditions they need. Cover internal cases too: an employee, copilot or agent with legitimate broad access and no outside attacker. Other actors: external attacker, vendor, regulator, accident. -->

[Text]

## Scenarios

<!-- Minimum 1, maximum 2. Maximum 100 words each. Give each a short bold title. Base them on documented incidents or published research where possible. If there are two, make them different: for example one with an attacker and one without. -->

**1. [Short title.]** [Text]

**2. [Short title.]** [Text]

## Impact

<!-- Maximum 5 bullets. The technical and compliance consequence. Start each with the property at risk. The financial consequence goes in Loss types. -->

- **[Confidentiality / Integrity / Availability / Compliance]:** [Consequence]
- **[Property]:** [Consequence]
- **[Property]:** [Consequence]

## Loss types

<!--
The financial loss this risk leads to, in the terms insurers and risk managers use.
Choose up to six loss types that best fit this entry, strongest first. Leave out the ones that do not apply.
Use the names exactly as written in the menu:
  Privacy liability / Regulatory fines and penalties / Breach response costs / Business interruption /
  Supplier business interruption / Data and model restoration / Intellectual property loss /
  Third-party liability / Content and media liability / Contractual penalties / Fraud and extortion /
  Reputational harm
Definitions are in GDS-v2-overview.md. If nothing on the menu fits, propose a new loss type to the group.
Applies: Primary (the loss this risk usually causes) or Secondary (it happens in some cases).
Reputational harm fits almost every entry: include it only where public exposure is the main consequence.
-->

| Loss type | Applies | How this risk causes it |
|---|---|---|
| [Loss type from the menu] | [Primary / Secondary] | [One line] |
| [Loss type from the menu] | [Primary / Secondary] | [One line] |
| [Loss type from the menu] | [Primary / Secondary] | [One line] |

## Mitigations

<!--
Maximum 5 controls per tier. One sentence per control.
Control ID format: entry number, tier, control number, for example GDS03-T1-02.
Scope: Buy, Build or Both.
Verification: how a team or auditor confirms the control is working.
-->

### Tier 1 (Foundational)

<!-- Controls a team can ship in one sprint with existing tooling. -->

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| [GDS##-T1-01] | **[Control name]:** [One sentence] | [Buy / Build / Both] | [Role] | [Check or evidence] |
| [GDS##-T1-02] | | | | |
| [GDS##-T1-03] | | | | |

### Tier 2 (Hardening)

<!-- Controls that need architecture changes, new tooling or cross-team coordination. -->

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| [GDS##-T2-01] | **[Control name]:** [One sentence] | [Buy / Build / Both] | [Role] | [Check or evidence] |
| [GDS##-T2-02] | | | | |
| [GDS##-T2-03] | | | | |

### Tier 3 (Advanced)

<!-- Controls that assume a mature program: red teaming, differential privacy, custom detection. -->

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| [GDS##-T3-01] | **[Control name]:** [One sentence] | [Buy / Build / Both] | [Role] | [Check or evidence] |
| [GDS##-T3-02] | | | | |

## Known CVEs and exploits

<!-- Maximum 5. Real CVE IDs only, each checked against the CVE record. If there are none, write "None" and one line explaining why. Date: the day the CVE record was published, as MM/DD/YYYY. -->

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| [CVE-YYYY-NNNNN] | [Product] | [MM/DD/YYYY] | [One line] | [URL] |

## Incidents and research

<!-- Maximum 5. Public incidents, disclosures and published research that are not CVEs. Date: the day the incident was first publicly reported or the research was published, as MM/DD/YYYY. -->

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| [Name] | [Incident / Research] | [MM/DD/YYYY] | [One line] | [URL] |

## Mappings

<!-- Codes only, no description. Write "None" where nothing applies. -->

| Framework | Codes |
|---|---|
| Related entries in this document | [GDS##, GDS##] |
| OWASP Top 10 for LLM Applications | [LLM##:2026] |
| OWASP Top 10 for Agentic Applications | [ASI##] |
| Regulations and standards | [For example GDPR Art. 17, EU AI Act Art. 10] |

## References

<!-- Maximum 8. Format: Author or organization, "Title", year. URL. Check every link before submitting. -->

1. [Author or organization], "[Title]", [year]. [URL]
2.

---

<!-- Pre-submission checklist. Delete before publishing. -->

## Author checklist

- [ ] Every heading above is present and in the original order
- [ ] Each section is within its limit; the entry is no more than 1,500 words excluding references
- [ ] There are one or two scenarios, each with a title
- [ ] Loss types are chosen from the menu, no more than six, and the Profile lists the Primary ones
- [ ] "What to do first" has no more than 3 plain-language actions
- [ ] All three mitigation tiers have at least one control, each with scope, owner and verification
- [ ] Every CVE ID has been checked against its record and every link works
- [ ] Cross-references use GDS codes
- [ ] The v1 reference is filled in
- [ ] No comments or placeholders remain

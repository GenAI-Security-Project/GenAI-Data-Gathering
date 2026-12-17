# GDS20:2027 — Model Exfiltration & IP Replication

> An adversary uses legitimate API access to query a proprietary model systematically and trains a copy on its outputs, replicating its capabilities without stealing weights or training data.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI20 |
| Data assets affected | Model artifacts, Runtime data |
| Lifecycle stage | Inference |
| Property at risk | Confidentiality |
| Loss types | Intellectual property loss |
| Scope | Both |
| Owning roles | Security, Product, Privacy and legal |

## Why it matters

A competitor does not need to break in to copy a model. With an ordinary account they can send huge numbers of questions, collect the answers and train their own model to behave the same way. Years of investment are reproduced at a fraction of the cost, and nothing was technically stolen.

## What to do first

1. Set limits on how much any one account can query, by number of requests and by volume.
2. Prohibit model extraction in your terms of service.
3. Watch for accounts sending unusually large or systematic batches of prompts.

## How it unfolds

Model exfiltration, often called a distillation attack, works through the front door:

- **Systematic querying:** the adversary probes the proprietary teacher model repeatedly through legitimate API access.
- **Distillation:** the collected input and output pairs train a smaller student model that reproduces the teacher's behaviour.
- **Targeted extraction:** campaigns focus on high-value capabilities such as advanced reasoning, coding assistance, agentic workflows or tool use.
- **Reasoning harvesting:** prompting the model to explain itself step by step captures signals that make the student more sample-efficient and better at generalizing, even with a different architecture or fewer parameters.

## Threat actors and preconditions

- **Competitors and private companies:** accelerate their own model development at much lower cost.
- **Researchers:** run extraction campaigns to study or reproduce capabilities.
- **Malicious actors:** build derivative models outside the provider's safeguards.

Preconditions: legitimate API access; reasoning traces exposed on external endpoints; static or absent query budgets.

## Scenarios

**1. A hundred thousand prompts for the reasoning.** An attacker runs a campaign of more than 100,000 prompts, each with systematic instructions that coerce a proprietary model into outputting its full internal reasoning alongside the final answer. The aim is to capture the model's chain-of-thought logic and reproduce its reasoning capability in a separate, untrusted model.

## Impact

- **Confidentiality:** the investment in training, fine-tuning and developing the model is lost as intellectual property
- **Confidentiality:** adversaries build clones or derivative products quickly and cheaply
- **Confidentiality:** core capabilities are replicated, removing competitive advantage

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Intellectual property loss | Primary | Model capabilities and reasoning behaviour replicated by a competitor |
| Breach response costs | Secondary | Investigating extraction campaigns and pursuing legal action |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS20-T1-01 | **Rate limiting and query budgets:** Enforce hard rate limits and cumulative budgets per key, user and organization, covering requests and tokens over rolling windows. | Both | Security | A test account is stopped at its budget |
| GDS20-T1-02 | **Terms of service enforcement:** Prohibit extraction, systematic distillation and unauthorized replication in service terms, with enforcement mechanisms defined before external exposure. | Build | Privacy and legal | Terms published; an enforcement procedure is documented |
| GDS20-T1-03 | **API access monitoring:** Monitor for high-volume, systematic or structured querying, including sequential prompt sweeps and reasoning coercion instructions. | Both | Security | A simulated sweep appears in monitoring within the agreed time |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS20-T2-01 | **Behavioural analytics for distillation:** Detect output similarity clustering across sessions, high-variation prompts with a stable instruction structure and reasoning coercion, with alerting and account review. | Build | Security | A simulated campaign triggers an account review |
| GDS20-T2-02 | **Output perturbation for suspected extraction:** Degrade output fidelity or add controlled noise for sessions showing distillation-like behaviour, without affecting legitimate users. | Build | Product | Flagged test sessions receive perturbed output |
| GDS20-T2-03 | **Reasoning trace controls:** Restrict internal reasoning output by default on external endpoints, and constrain its scope and format where it is a product feature. | Build | Product | External endpoints do not return internal reasoning by default |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS20-T3-01 | **Output watermarking:** Embed cryptographic or statistical watermarks in outputs to trace extracted logic to its source session and support legal action. | Build | Data and ML engineering | A watermark is detectable in a model trained on test outputs |
| GDS20-T3-02 | **Adaptive rate limiting:** Tighten budgets in real time as output similarity across a session's history shows evidence of systematic extraction. | Build | Security | The budget tightens during a simulated campaign |
| GDS20-T3-03 | **Extraction red teaming:** Test externally exposed model APIs periodically for distillation feasibility, including reasoning harvesting and systematic capability probing. | Build | Security | Red-team report at the agreed interval |

## Known CVEs and exploits

None. Model extraction through an API is abuse of legitimate access, not a software vulnerability.

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Reasoning trace coercion campaigns | Incident | 2026 | Observed campaigns, including by researchers and private companies, to capture proprietary model reasoning | No link given in v1 |
| Distillation campaigns detected by Anthropic | Incident | 02/23/2026 | Large-scale query campaigns used to extract model capabilities for distillation | https://www.anthropic.com/news/detecting-and-preventing-distillation-attacks |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS18 |
| OWASP Top 10 for LLM Applications | LLM06:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | None specific |

## References

1. Anthropic, "Detecting and preventing distillation attacks". https://www.anthropic.com/news/detecting-and-preventing-distillation-attacks
2. Google Cloud Blog, post on model extraction and reasoning trace coercion, February 2026. No link given in v1.
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- The Anthropic reference was listed under DSGAI18 in v1 and is moved here.
- v1 cites a Google Cloud Blog post and Anthropic announcements from February 2026 without links or titles.

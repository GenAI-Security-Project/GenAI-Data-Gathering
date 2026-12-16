# GDS01:2027 — Sensitive Data Leakage

> A model, RAG pipeline or agent returns personal data, secrets or proprietary information to someone not entitled to it, including data that persists in weights and embeddings after deletion.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI01 |
| Data assets affected | Source data, Derived data, Model artifacts, Runtime data |
| Lifecycle stage | Training and fine-tuning, Retrieval (RAG), Inference, Downstream outputs |
| Property at risk | Confidentiality, Compliance |
| Loss types | Privacy liability, Regulatory fines and penalties, Breach response costs |
| Scope | Both |
| Owning roles | Security, Data and ML engineering, Privacy and legal |

## Why it matters

An AI assistant can hand out customer records, credentials or trade secrets simply because someone asked. Often nothing is hacked: the data was already in the training set or in documents the assistant can search. Deleting the original record does not remove it from the model, so the leak can recur and erasure requests can fail.

## What to do first

1. Review who can access the folders, drives and channels your assistant searches, and remove access that is broader than needed.
2. Remove or mask personal data and credentials before documents are used for training or search.
3. Turn on "no training, no retention" for uploads with your AI provider, and get it in the contract.

## How it unfolds

Sensitive data reaches the wrong person by four routes:

- **Memorization:** models reproduce training data verbatim or nearly so. Fine-tuned models and LoRA adapters are the most exposed, because they train on small, specific corpora and memorize rare records.
- **Retrieval:** a RAG system returns passages that are semantically close to the query, whether or not the user should see them.
- **Side channels:** error messages, logs, telemetry and generated media (images, PDFs, transcripts, metadata) carry data past text-based filters.
- **Persistence:** machine unlearning is immature, so data stays in weights and embeddings after the source record is deleted.

The usual precursor is oversharing. Shared drives, public channels and legacy permissions put data within the assistant's reach; the model then behaves as designed and still leaks.

## Threat actors and preconditions

- **Ordinary users:** employees or customers whose normal questions return overshared data. No attack is needed.
- **Opportunistic users:** people who use high-recall prompts and enumeration to pull out personal data, credentials or proprietary text.
- **Targeted attackers:** those who run systematic extraction against fine-tuned models and adapters, or plant instructions in content the assistant reads so that it sends data to an external address.

Preconditions: query access to the model or assistant; unredacted data in training sets or indexes; retrieval without per-document access control; output filtering that is missing, inconsistent, or applied to each chunk of a streamed reply on its own.

## Scenarios

**1. A chatbot repeats another customer's record.** A support chatbot is fine-tuned on historical tickets that were ingested without redaction. A customer asking about a billing error receives a reply containing another customer's Social Security number. The company has a reportable breach and no quick way to tell what else the model has memorized.

**2. Deletion that does not delete.** A user asks for their data to be erased. The company removes the record from its database, but embeddings derived from it stay in the vector index and keep surfacing in retrieval results. The company cannot show the regulator that the data is gone.

## Impact

- **Confidentiality:** personal data, health data, secrets or intellectual property exposed to unauthorized people
- **Compliance:** breach of GDPR, HIPAA or CCPA obligations
- **Compliance:** erasure requests cannot be verifiably met, because data persists in weights and embeddings
- **Confidentiality:** leaked credentials are used to compromise other systems

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Privacy liability | Primary | Claims from the people whose personal data was exposed |
| Regulatory fines and penalties | Primary | Enforcement under GDPR, Swiss revDSG, HIPAA or CCPA, including for erasure requests that cannot be met |
| Breach response costs | Primary | Investigation, notification of affected people, legal support and rotation of leaked credentials |
| Intellectual property loss | Secondary | Trade secrets or proprietary content disclosed through outputs |
| Data and model restoration | Secondary | Purging the index, rebuilding embeddings or retraining the model to remove the leaked data |
| Contractual penalties | Secondary | Damages owed to business customers whose confidential data was exposed |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS01-T1-01 | **Oversharing reduction:** find and remove over-broad or inherited access in the systems that feed RAG. | Both | Security | Access review of every RAG source, repeated quarterly |
| GDS01-T1-02 | **Data minimization:** redact or tokenize sensitive fields before training or indexing. | Build | Data and ML engineering | Scan of the index and training set finds no unmasked identifiers or secrets |
| GDS01-T1-03 | **Retrieval access control:** enforce per-document permissions at query time and abstain when the user lacks access. | Both | Data and ML engineering | A test user without access cannot retrieve a restricted test document |
| GDS01-T1-04 | **Output controls:** run personal data and secret detectors on generated output before it is released, holding back streamed text until no match can still extend into it; regex alone fails when the reply is in another language or encoded. | Both | Security | Seeded test strings are blocked, including translated and encoded variants and, when the reply is streamed, with the string split between chunks at every position |
| GDS01-T1-05 | **No-train, no-retain policy:** exclude user uploads from training and retention unless explicitly approved. | Both | Privacy and legal | Provider contract terms and configuration settings on file |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS01-T2-01 | **Detection and rate limiting:** scan prompts and outputs in real time, alert on enumeration and scraping, and rate-limit repeated queries on sensitive topics. | Both | Security | A simulated enumeration run raises an alert and is throttled |
| GDS01-T2-02 | **Exfiltration channel blocking:** block image rendering to external URLs and restrict tool callback targets to an allow-list. | Both | Security | A test injection cannot make the assistant call an unlisted domain |
| GDS01-T2-03 | **Memory isolation:** isolate agent memory per user and task, sanitize content before it is written, and expire long-lived state. | Both | Data and ML engineering | Data written in one user's session is not retrievable from another's |
| GDS01-T2-04 | **Format-preserving encryption:** keep the structure of fields such as card numbers without exposing the value. | Build | Data and ML engineering | Sampled prompts and index entries contain only encrypted values |
| GDS01-T2-05 | **Encryption in transit and at rest:** cover prompts, indexes, embeddings and logs. | Both | Security | Configuration audit of every data store in the pipeline |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS01-T3-01 | **Leakage red teaming:** run continuous adversarial tests for data leakage, with regression tests for known sensitive strings. | Build | Security | Red-team report per release; regression suite passes |
| GDS01-T3-02 | **Privacy-preserving training:** apply differential privacy during training and audit models with membership inference tests. | Build | Data and ML engineering | Documented privacy budget; audit results below the agreed threshold |
| GDS01-T3-03 | **Verifiable erasure:** design and test deletion that reaches raw data, embeddings and model checkpoints. | Build | Privacy and legal | A deleted test record cannot be found in any store or model output |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2025-32711 | Microsoft 365 Copilot ("EchoLeak") | 06/11/2025 | A crafted email made the assistant send data from the user's context to an attacker, with no user action | https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-32711 |
| CVE-2024-5184 | EmailGPT | 06/05/2024 | Direct prompt injection let a user take over the service logic | https://nvd.nist.gov/vuln/detail/CVE-2024-5184 |
| CVE-2026-0612 | The Librarian | 01/16/2026 | The assistant's `web_fetch` tool leaked information and could proxy requests through the vendor's infrastructure | https://nvd.nist.gov/vuln/detail/CVE-2026-0612 |
| CVE-2026-121558 | intelligent-audit-system (AuditPilot) | 11/03/2026 | The agentic RAG metadata check trusted a caller-supplied project ID, so a user scoped to one project could retrieve knowledge chunks from other projects | https://nvd.nist.gov/vuln/detail/CVE-2026-121558 |
| CVE-2026-135614 | Amazon ECS MCP Server | 11/24/2026 | The troubleshooting tool failed to redact cleartext container environment values and secret references, which prompt injection could make the agent return | https://nvd.nist.gov/vuln/detail/CVE-2026-135614 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Markdown injection in Copilot Chat and Gemini | Research | 12/04/2025 | Rendered images can carry context data to an attacker's server | https://checkmarx.com/zero-post/exploiting-markdown-injection-in-ai-agents-microsoft-copilot-chat-and-google-gemini/ |
| Image-rendering exfiltration in Sourcegraph Amp | Research | 08/17/2025 | The same channel in a coding agent; fixed by the vendor | https://embracethered.com/blog/posts/2025/amp-code-fixed-data-exfiltration-via-images |
| Split-value leak in a streaming PII redactor (Mastra `PIIDetector`) | Research | 09/13/2026 | A redactor that checked streamed text with a fixed carry-over logged a redaction after the first part of the value had been sent; the fix holds text back | https://github.com/mastra-ai/mastra/issues/23783 |
| ChatGPT Lockdown Mode bypass | Research | 11/05/2026 | A pop-up escape from the HTML preview sandbox let injected content send chat history and uploaded files to an outside server despite the anti-exfiltration mode; fixed by the vendor | https://research.checkpoint.com/2026/chatgpt-lockdown-mode-bypass-phishing-malware-delivery-and-silent-data-exfiltration/ |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS07, GDS11, GDS13, GDS14, GDS15, GDS18 |
| OWASP Top 10 for LLM Applications | LLM01:2026, LLM02:2026, LLM08:2026, LLM09:2026 |
| OWASP Top 10 for Agentic Applications | ASI01, ASI02 |
| Regulations and standards | GDPR Art. 5 and 17, HIPAA, CCPA/CPRA, Swiss revDSG |

## References

1. Microsoft Security Response Center, "M365 Copilot Information Disclosure Vulnerability (CVE-2025-32711)", 2025. https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-32711
2. Aim Labs, "EchoLeak", 2025. https://www.aim.security/lp/aim-labs-echoleak-m365
3. Black Duck Cybersecurity Research Center, "CyRC Vulnerability Advisory: CVE-2024-5184 prompt injection in EmailGPT service", 2024. https://www.synopsys.com/blogs/software-security/cyrc-advisory-prompt-injection-emailgpt.html
4. CERT/CC, "Vulnerability Note VU#383552" (The Librarian), 2026. https://kb.cert.org/vuls/id/383552
5. Checkmarx, "Exploiting Markdown Injection in AI agents: Microsoft Copilot Chat and Google Gemini", 2025. https://checkmarx.com/zero-post/exploiting-markdown-injection-in-ai-agents-microsoft-copilot-chat-and-google-gemini/
6. Johann Rehberger, "Data Exfiltration via Image Rendering Fixed in Amp Code", 2025. https://embracethered.com/blog/posts/2025/amp-code-fixed-data-exfiltration-via-images
7. NeuralTrust, "Why Your AI Model Might Be Leaking Sensitive Data", undated. https://neuraltrust.ai/blog/ai-model-data-leakage-prevention
8. OWASP AI Exchange, "Sensitive output handling", 2026. https://owaspai.org/go/sensitiveoutputhandling/

---

## Conversion notes (delete before publishing)

**Content moved out of this entry**

| v1 content | Reason | Suggested home |
|---|---|---|
| Ops hygiene: restrict logging, scrub traces | Tier 1 exceeded five controls; duplicates another entry | GDS14 |
| Prompt architecture hardening | General prompt injection defence, not specific to leakage | Mapping to LLM01:2026 |
| Compliance gating and policy-as-code | Compliance control | GDS08 |
| Extraction and distillation defense; reasoning-trace coercion pattern | Model theft, not data leakage | GDS20 |
| Federated learning | Detail beyond one sentence | Implementation guide |

**CVE check against v1**

| v1 citation | Finding | Action taken |
|---|---|---|
| CVE-2025-32711 | Confirmed; strong fit | Kept |
| CVE-2024-5184 | Confirmed; fits | Kept |
| CVE-2026-0612 | Confirmed; loose fit (information leak through a fetch tool) | Kept |
| CVE-2025-54794 | Exists, but v1 describes it as a prompt injection jailbreak. The record is a path restriction bypass in Claude Code allowing unauthorized file access. | Removed; candidate for GDS16 with a corrected description |
| CVE-2026-22708 | Exists, but it is a command execution flaw in Cursor's terminal allow-list, not a data leak | Removed; candidate for GDS16 |

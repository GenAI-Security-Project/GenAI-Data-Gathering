# GDS14:2027 — Excessive Telemetry & Monitoring Leakage

> Logs, traces and session captures record full prompts, responses, tool outputs and credentials in observability systems that are less protected and longer-lived than the systems they watch.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI14 |
| Data assets affected | Operational exhaust, Runtime data |
| Lifecycle stage | Telemetry |
| Property at risk | Confidentiality, Compliance |
| Loss types | Breach response costs, Privacy liability |
| Scope | Both |
| Owning roles | Security, Data and ML engineering |

## Why it matters

To debug AI systems, teams record everything: what users typed, what the model answered, the documents it fetched and the keys it used. It all lands in one logging system that many staff can search and that keeps data for months. One phished analyst account, or one curious employee, can take the lot.

## What to do first

1. Turn off recording of full prompts and responses by default, and log only the basics.
2. Limit who can search and export logs, and review that list regularly.
3. Delete logs on a schedule no longer than the data inside them may be kept.

## How it unfolds

Teams instrument every request and response with logs, traces and session captures to debug agent workflows and retrieval quality.

- **Everything is captured:** logging middleware writes full prompts, tool outputs, vector results and credentials into central observability stacks.
- **Agent traces go further:** they hold tool call parameters, retrieved documents, intermediate reasoning and payloads passed between agents, including credentials never meant to be logged.
- **Third parties are in the path:** external log analytics services must be secured to the same standard. OpenAI's November 2025 disclosure about Mixpanel shows that even limited data in an analytics provider matters.
- **One place, weak controls:** a compromised logging platform, mis-scoped search permissions or a curious insider gives bulk access to conversation histories, secrets and samples that were never meant to persist.

## Threat actors and preconditions

- **Account compromisers:** a phished analyst account with bulk export rights is enough.
- **Lateral movers:** target the observability stack because it aggregates sensitive data from many systems behind weaker controls.
- **Insiders:** analysts, ML engineers and operators can see far more than their role needs, and bulk export looks like ordinary investigation.

Preconditions: body-level logging on by default; broad search and export rights; retention longer than the source systems; no classification of log data.

## Scenarios

**1. Debug mode left on.** To investigate flaky agent behaviour, engineers enable a debug mode that logs full HTTP bodies for all traffic. This captures OAuth tokens, internal system prompts and pasted customer data. Months later a security analyst's account is phished, and the attacker exports weeks of observability data from the logging cluster.

## Impact

- **Confidentiality:** sensitive prompts, documents and secrets, aggregated in one place, are exfiltrated at scale
- **Compliance:** logs outlive and out-scope primary systems, creating retroactive privacy and regulatory exposure
- **Confidentiality:** blast radius is high, because observability often bypasses classification, masking and retention controls

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Breach response costs | Primary | Reviewing months of logs to establish what was exposed, and rotating every captured credential |
| Privacy liability | Primary | Conversation histories and pasted customer data exposed |
| Regulatory fines and penalties | Secondary | Personal data retained in logs beyond its permitted period |
| Fraud and extortion | Secondary | Captured tokens and keys used against other systems |
| Intellectual property loss | Secondary | System prompts and internal documents taken from traces |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS14-T1-01 | **Least logging by default:** Disable body-level logging by default, log prompts, responses and tool outputs at metadata level, and redact credentials, tokens, system prompts and personal data before any write. | Build | Data and ML engineering | With default settings, run a test request with distinct synthetic markers in the prompt, response, and tool output, plus a dummy credential. Confirm the corresponding exported logs and traces contain expected operational metadata and none of the markers or the dummy credential. |
| GDS14-T1-02 | **Hardened observability access:** Enforce role or attribute-based access on logging, tracing and monitoring platforms, and restrict bulk export and cross-session search to named approvers. | Both | Security | Only named approvers hold export rights in an access review |
| GDS14-T1-03 | **Retention aligned to source systems:** Keep log and trace retention no longer than that of the systems observed, with automated purge. | Build | Data and ML engineering | No log is older than the retention limit of its source |
| GDS14-T1-04 | **Third-party observability vendor controls:** Hold external log analytics and monitoring services to the standard of primary data processors: agreements, residency and sub-processor disclosure. | Buy | Procurement | Data processing agreement on file for each observability vendor |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS14-T2-01 | **Automated scanning of logs and traces:** Scan log streams and trace payloads at write time for personal data, credentials, keys and system prompt content, and redact or alert. | Both | Security | A seeded secret written to a log is redacted or alerted |
| GDS14-T2-02 | **Tiered debug logging:** Require approval for debug modes, scope them to the minimum traffic and expire them automatically, logging who approved and why. | Build | Data and ML engineering | Use a controlled test with made-up data only. Record which application and requests may use debug logging, when approval ends, where logs and traces are sent, and how long setting changes and log delivery should take. Before approval ends, send a test request and check that the expected debug details arrive. After approval ends and the allowed time for the setting change has passed, send a new request with different, unique test text in the prompt, response and agent tool output. Wait for log delivery, then check each listed destination: the new test text must be absent, but allowed basic details, such as request IDs and timing, must still arrive. Record request times, destinations checked and anything the test could not cover. A setting marked "off" or a search with no results is not enough on its own. |
| GDS14-T2-03 | **Encryption at rest:** Encrypt all log stores, trace databases and session capture stores, with access-controlled key management. | Both | Security | Configuration audit of every observability store |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS14-T3-01 | **Log leak red teaming and exercises:** Test the observability stack as an exfiltration target, including platform compromise, insider bulk export and phished analyst accounts, at least once a year. | Build | Security | Exercise report and tracked actions each year |
| GDS14-T3-02 | **Behavioural anomaly detection:** Detect bulk exports, cross-session searches, large trace downloads and out-of-pattern access, with alerting and session suspension. | Both | Security | A simulated bulk export is detected and suspended |

## Known CVEs and exploits

| CVE | Product | Date | What it shows | Link |
|---|---|---|---|---|
| CVE-2026-135287 | LiteLLM Proxy | 11/23/2026 | Any API key holder could register a process-wide logging callback to an unconfigured observability integration and leak all users' prompts and responses | https://nvd.nist.gov/vuln/detail/CVE-2026-135287 |
| CVE-2026-135747 | Apache IoTDB MCP Server | 11/24/2026 | The MCP server wrote the database connection password to its startup logs in plaintext | https://nvd.nist.gov/vuln/detail/CVE-2026-135747 |

## Incidents and research

| Name | Type | Date | What it shows | Link |
|---|---|---|---|---|
| Mixpanel incident disclosed by OpenAI | Incident | 11/26/2025 | A third-party analytics provider became the point of exposure | https://openai.com/index/mixpanel-incident/ |
| GMI Cloud inference logging incident | Incident | 11/24/2026 | Keeping prompt and response content for diagnostics creates another place where sensitive AI data can be exposed. GMI Cloud confirmed unauthorized access to its logging system and reported that stored prompts and responses may have been exposed. | https://www.gmicloud.ai/en/blog/security-incident-affecting-gmi-cloud-endpoints-on-openrouter |

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS02, GDS07, GDS15 |
| OWASP Top 10 for LLM Applications | LLM02:2026, LLM08:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR Art. 5 |

## References

1. OpenAI, "What to know about a recent Mixpanel security incident", 2025. https://openai.com/index/mixpanel-incident/
2. OpenTelemetry, "GenAI semantic attribute registry," entries for input messages, output messages, and tool-call arguments and results. https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/registry/README.md
3. OpenTelemetry, "Semantic conventions for GenAI client inference spans," prompt name, version, and opt-in template variables. https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/registry/spans/gen_ai.client.inference.md
4. OpenTelemetry, "Semantic conventions for generative AI spans," section "Capturing instructions, inputs, and outputs." https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/README.md#capturing-instructions-inputs-and-outputs
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- Three of v1's references are one vendor's product pages; independent sources should replace them.
- The title given for the OpenAI reference is approximate and should be checked.

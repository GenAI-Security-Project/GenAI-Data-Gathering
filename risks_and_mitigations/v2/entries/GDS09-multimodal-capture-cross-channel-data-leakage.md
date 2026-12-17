# GDS09:2027 — Multimodal Capture & Cross-Channel Data Leakage

> Images, audio, video and scanned documents, and the text and embeddings extracted from them, are stored and reused under weaker controls than the sensitive content they hold.

## Profile

| Field | Value |
|---|---|
| List status | Draft; number provisional until the list is locked |
| v1 reference | DSGAI09 |
| Data assets affected | Source data, Derived data, Runtime data, Operational exhaust |
| Lifecycle stage | Inference, Training and fine-tuning, Telemetry |
| Property at risk | Confidentiality, Compliance |
| Loss types | Privacy liability, Regulatory fines and penalties, Breach response costs |
| Scope | Both |
| Owning roles | Security, Data and ML engineering, Privacy and legal |

## Why it matters

People show AI assistants screenshots, whiteboard photos, passport scans and voice notes. The pictures may be protected, but the text the system reads out of them is often logged, indexed or kept for training with no protection at all. Faces, voices and identity documents also fall under stricter laws than ordinary personal data.

## What to do first

1. Treat every uploaded image, recording and scan as highly sensitive by default.
2. Delete uploads soon after the task is done, and keep them out of training unless the person agreed.
3. Give text extracted from an image or recording the same protection as the original file.

## How it unfolds

Users upload screenshots of dashboards, photos of whiteboards, scans of passports, PDFs and voice notes so a multimodal assistant can understand the context. The files are processed and kept in object stores, embeddings and logs.

- **Derivative sprawl:** extracted text, transcripts, thumbnails and metadata are stored apart from the original, often at a lower classification. The image is secured; the logged text is forgotten.
- **Retention and reuse:** weak redaction, unclear retention or reuse for training keeps sensitive visual and audio data far beyond its original purpose.
- **Recovery:** attackers compromise storage buckets, or use inversion techniques to recover details from multimodal embeddings.

## Threat actors and preconditions

- **Storage intruders:** reach object stores, logging systems or embedding stores holding raw media and its derivatives.
- **Derivative hunters:** target extracted text that has been indexed, logged or reused for analytics, with no need for the raw file.
- **Correlators:** combine a partial name on a whiteboard, a badge number in a photo and a voice recording to re-identify people or reconstruct operations.
- **Embedding probers:** use model inversion or systematic querying where embeddings are exposed through search APIs or shared across services.

Preconditions: media treated as input for understanding instead of regulated data; unclassified derivatives; data loss prevention that covers text only.

## Scenarios

**1. A screenshot with keys in it.** A support engineer shares a screenshot of an internal admin panel showing full customer details and API keys. The multimodal assistant reads it to debug an issue and stores the image and the extracted text in a training bucket. Later the bucket is exposed through a misconfigured access list, leaking both the screenshots and the structured data extracted from them.

## Impact

- **Confidentiality:** secrets, credentials, biometric data, identity documents and sensitive files leak through images and audio, outside text-based controls
- **Confidentiality:** visual, audio and text traces are combined to re-identify people or infer sensitive attributes
- **Compliance:** biometrics, faces and identity documents fall under stricter regimes than ordinary personal data

## Loss types

| Loss type | Applies | How this risk causes it |
|---|---|---|
| Privacy liability | Primary | Exposure of identity documents, faces and voices |
| Regulatory fines and penalties | Primary | Biometric and special-category data handled without the required safeguards |
| Breach response costs | Primary | Finding and notifying across raw media and every derivative |
| Fraud and extortion | Secondary | Leaked credentials and identity documents used for account takeover or identity fraud |

## Mitigations

### Tier 1 (Foundational)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS09-T1-01 | **High-sensitivity default classification:** Classify all multimodal uploads as high-sensitivity by default, with stricter storage, access and retention applied automatically. | Build | Data and ML engineering | A new upload receives the high-sensitivity label with no manual tagging |
| GDS09-T1-02 | **Detection on extracted text:** Scan text extracted from images and audio for personal data and secrets at ingestion, mask or reject it, and give derivatives the source's classification. | Both | Security | A test screenshot containing a key is masked or rejected |
| GDS09-T1-03 | **Short retention for transient uploads:** Separate temporary upload storage from long-term corpora and delete transient content automatically on a short time-to-live. | Build | Data and ML engineering | Transient uploads are gone after the time-to-live |
| GDS09-T1-04 | **Training opt-out by default:** Exclude user-uploaded images, audio and documents from training unless explicit consent and minimization guarantees are in place. | Build | Privacy and legal | Training sets contain no user uploads without a consent record |

### Tier 2 (Hardening)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS09-T2-01 | **On-device or enclave pre-processing:** Perform initial text and speech extraction on the device or in a secure enclave, and transmit only redacted or encoded results. | Build | Data and ML engineering | Raw media is not observed leaving the controlled environment |
| GDS09-T2-02 | **Derivative tagging:** Propagate classification labels and retention policies automatically to extracted text, transcripts, embeddings and log entries. | Build | Data and ML engineering | Sampled derivatives carry the label of their source media |
| GDS09-T2-03 | **Multimodal data loss prevention and privacy review:** Extend data loss prevention policies and privacy reviews to screenshots, identity documents, whiteboards and voice recordings. | Both | Security | A test image with marked data is caught by policy |
| GDS09-T2-04 | **Protected embeddings:** Encrypt or tokenize sensitive content from multimodal inputs within embedding stores. | Build | Data and ML engineering | Embedding store audit shows protection applied to sensitive collections |

### Tier 3 (Advanced)

| ID | Control | Scope | Owner | Verification |
|---|---|---|---|---|
| GDS09-T3-01 | **Multimodal red teaming:** Test pipelines before deployment for cross-modal inference, including re-identification by combining visual, audio and text traces. | Build | Security | Red-team report for each multimodal release |
| GDS09-T3-02 | **Distribution monitoring and outlier review:** Monitor multimodal input distributions continuously and sample manually to catch anomalous uploads before they reach training or analytics. | Build | Data and ML engineering | Sampling log with findings and follow-up |
| GDS09-T3-03 | **Biometric and identity data review:** Hold a dedicated legal and privacy review for any pipeline processing faces, voice prints or identity documents before deployment. | Build | Privacy and legal | Sign-off on file for each such pipeline |

## Known CVEs and exploits

None. No multimodal-specific CVE is recorded. Regulators and researchers note that multimodal AI widens the attack surface when images and audio of people and places are processed.

## Incidents and research

None recorded in v1.

## Mappings

| Framework | Codes |
|---|---|
| Related entries in this document | GDS01, GDS07, GDS14, GDS18 |
| OWASP Top 10 for LLM Applications | LLM02:2026 |
| OWASP Top 10 for Agentic Applications | None |
| Regulations and standards | GDPR Art. 9, BIPA |

## References

1. European Data Protection Supervisor, "Multimodal artificial intelligence". https://www.edps.europa.eu/data-protection/technology-monitoring/techsonar/multimodal-artificial-intelligence
2. TechMonitor, "Multimodal AI models pose increased risks for abuse and harmful content". https://www.techmonitor.ai/ai-and-automation/multimodal-ai-models-increased-risks-abuse-harmful-content/
3. Pillar Security, "Securing Multimodal AI". https://www.pillar.security/blog/securing-multimodal-ai
---

## Conversion notes (delete before publishing)

- CVEs, incidents and references are carried over from v1 and have not yet been checked against their records.
- Loss types, owners, verification checks, "What to do first" and mappings are new in v2 and need subject-matter review.
- v1 records no specific public incident for this entry; one should be added.

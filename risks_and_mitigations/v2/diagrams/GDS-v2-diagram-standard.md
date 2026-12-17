# OWASP GenAI Data Security Risks and Mitigations v2: diagram standard

Status: draft for team review, 1 December 2026. Diagrams are added once the list is locked.

## Purpose

Every entry gets one diagram. All diagrams share one layout, one set of element names and icons, and one colour scheme, so a reader who has understood one can read any other. An entry chooses which standard elements appear and supplies its own text; it never changes the design.

Each diagram answers five questions:

1. Where does the data come from (upstream)?
2. What happens to it inside the AI system?
3. Where does it go (downstream), and what by-products does it leave?
4. Where does this risk occur, and which controls address it?
5. Who can trigger it, and what is at stake?

## How it works

Authors do not draw anything. They fill in a short spec file for the entry, and a script draws the diagram from it.

| File | Role |
|---|---|
| `gds_diagram.py` | The generator. Holds the layout, colours, icons and standard elements. Python 3, no extra packages. |
| `GDS##-diagram.json` | The entry's spec: which elements appear, the risk points, the actors, the summary strip. |
| `GDS##-diagram.svg` | The output. Vector image, 1600 × 1030, embedded in the entry. |

To generate:

```
python3 gds_diagram.py GDS01-diagram.json GDS01-diagram.svg
```

Because the design lives in one script, a change to a colour, an icon or the layout is made once and every diagram is regenerated to match.

**Placement in the entry:** a `## Data flow diagram` section directly after "How it unfolds", containing the image and nothing else:

```
![GDS01 data flow and risk points](GDS01-diagram.svg)
```

The section does not count toward the entry's 1,500-word limit. The diagram carries its own text description for screen readers, taken from the spec.

## Layout

The layout is fixed. Every diagram has the same six areas in the same positions.

| Area | Position | Content | Limit |
|---|---|---|---|
| Title | Top | Entry code and name; the line "Data flow and risk points" | Set from the spec |
| Stage panels 1 to 4 | Main row, left to right | Upstream, Preparation, AI system, Downstream; each holds element cards | 4 cards per panel |
| Who can trigger it | Lower left | The actors from the entry's "Threat actors and preconditions" | 3 actors |
| Risk points and controls | Lower centre | Numbered risk points, each with the controls that address it | 5 risk points |
| Panel 5: Operational exhaust | Lower right | Logs, caches, backups | 3 cards |
| At a glance | Bottom strip | Five facts from the entry's Profile | 5 cells |

A panel with no cards for an entry stays in place, empty, so positions never shift between diagrams. A legend runs along the bottom edge.

## The five stages

| # | Stage | ID | What belongs here |
|---|---|---|---|
| 1 | Upstream | `UP` | Where data originates, before the AI system touches it |
| 2 | Preparation | `PREP` | Steps that turn source data into something a model can use |
| 3 | AI system | `CORE` | The stores and processes that make up the running system |
| 4 | Downstream | `DOWN` | Where outputs and actions land |
| 5 | Operational exhaust | `OPS` | By-products of running the system |

## Standard elements

Each element has a fixed ID, label, sub-label and icon, defined in the generator. A spec refers to an element by its ID only.

| Stage | ID | Label | Sub-label | Kind |
|---|---|---|---|---|
| 1 Upstream | `SRC` | Enterprise sources | Drives, wikis, tickets, CRM | Store |
| 1 Upstream | `UPL` | User uploads | Files, images, audio | Store |
| 1 Upstream | `PRM` | User prompt | Questions and instructions | Store |
| 1 Upstream | `EXT` | Third-party data | Public and licensed sources | External |
| 1 Upstream | `SUP` | Supplier artifacts | Models, datasets, plugins | External |
| 2 Preparation | `ING` | Ingestion and preparation | Collect, clean, classify | Process |
| 2 Preparation | `ANO` | Anonymization and synthesis | Mask, tokenize, synthesize | Process |
| 2 Preparation | `LBL` | Labeling and review | Human annotation | Process |
| 2 Preparation | `TRN` | Training and fine-tuning | Weights and adapters | Process |
| 2 Preparation | `EMB` | Embedding | Text to vectors | Process |
| 3 AI system | `DS` | Training dataset | Curated training data | Store |
| 3 AI system | `MDL` | Model and adapters | Weights, LoRA, checkpoints | Store |
| 3 AI system | `VDB` | Vector index | Embeddings store | Store |
| 3 AI system | `MEM` | Agent memory | Persistent state | Store |
| 3 AI system | `IDN` | Agent credentials | Tokens, keys, delegations | Store |
| 3 AI system | `CTX` | Prompt and context | Retrieval and assembly | Process |
| 3 AI system | `INF` | Inference | Model generates a response | Process |
| 3 AI system | `AGT` | Agent and tools | Plans and calls tools | Process |
| 4 Downstream | `OUT` | Output | Text, code, media, actions | Process |
| 4 Downstream | `USR` | User | Employee or customer | Actor |
| 4 Downstream | `SYS` | Downstream systems | Apps, APIs, workflows | Process |
| 4 Downstream | `DBS` | Enterprise data stores | Databases and warehouses | Store |
| 4 Downstream | `PRV` | External provider | Model or SaaS vendor | External |
| 4 Downstream | `REG` | Regulator | Supervisory authority | Actor |
| 4 Downstream | `ATK` | Attacker | External adversary | Threat |
| 5 Operational exhaust | `LOG` | Logs and telemetry | Prompts, traces, metrics | Store |
| 5 Operational exhaust | `CCH` | Caches | Stored prompts and responses | Store |
| 5 Operational exhaust | `BKP` | Backups and snapshots | Copies and replicas | Store |

**Entry-specific elements.** An entry may add up to three of its own. The ID starts with `X`, and the spec gives the label, sub-label, kind and an icon from the generator's icon set:

```json
{"id": "XEXT", "label": "Browser extension", "sub": "Reads every page", "kind": "external", "icon": "box"}
```

If two entries need the same new element, add it to the generator and to this table instead.

## Visual language

| Meaning | How it is shown |
|---|---|
| Store (data at rest) | Green icon |
| Process (data in use) | Blue icon |
| Actor (person or body) | Grey icon |
| External (outside the organization's control) | Amber icon, dashed amber border |
| Threat actor | Red icon, red border |
| Risk point | Red numbered badge (R1 to R5) on the card where it occurs |
| Where harm lands or data persists | Thick red border around the card |
| Control | Violet pill carrying the short control ID (T1-03 for GDS01-T1-03) |
| Direction of flow | Chevrons between the stage panels, always left to right |
| By-products | Dashed arrow from the AI system to panel 5 |

Meaning is never carried by colour alone: every colour comes with an icon, a border style or a label.

Colours, in the generator's design tokens:

| Token | Value | Token | Value |
|---|---|---|---|
| Background | `#0B1220` | Store | `#34D399` |
| Panel | `#0F1A30` | Process | `#60A5FA` |
| Panel outline | `#38BDF8` | Actor | `#CBD5E1` |
| Card | `#16233F` | External | `#FBBF24` |
| Text | `#F1F5F9` | Threat | `#F87171` |
| Secondary text | `#94A3B8` | Risk | `#EF4444` |
| | | Control | `#A78BFA` on `#2E2459` |

## The spec

| Field | Content | Rules |
|---|---|---|
| `code`, `name` | Entry code and name | As in the entry header |
| `description` | One or two sentences describing the flow and where the risk occurs | Used as the text alternative |
| `stages` | For `UP`, `PREP`, `CORE`, `DOWN`: a list of cards | Up to 4 per stage, in flow order |
| card `risks` | Risk point IDs shown on the card | Put each badge on the card where the risk occurs |
| card `affected` | `true` for a thick red border | At most 3 cards |
| `exhaust` | Element IDs for panel 5 | Up to 3 |
| `actors` | Label, one line of text, and `"threat": true` for an attacker | Up to 3, from the entry's threat section |
| `risks` | ID, one line of text, and short control IDs | Up to 5, numbered in flow order, left to right; up to 3 controls each |
| `glance` | Five label and value pairs | Property at risk, Primary loss types, Data assets, Scope, Owning roles |

Writing rules:

- **Risk text:** one line, at most 60 characters, a plain statement of what goes wrong.
- **Actor text:** at most 70 characters.
- **Controls:** only IDs that exist in the entry's mitigation tables. Prefer Tier 1.
- **Glance values:** copied from the entry's Profile, not reworded.

## Worked example: GDS01 Sensitive Data Leakage

![GDS01 data flow and risk points](GDS01-diagram.svg)

The spec that produced it is `GDS01-diagram.json`. In brief:

- **Stages:** three upstream sources; ingestion, training and embedding; the model, vector index, context and inference; the output, the user and the attacker.
- **Risk badges:** R1 on ingestion, R2 on the model, R3 on prompt and context, R4 and R5 on the output.
- **Red borders:** the model and the vector index, where data persists, and the output, where it escapes.
- **Exhaust:** logs and telemetry.

## How entries differ

The design stays fixed; only the selection changes.

| Entry type | What it typically shows |
|---|---|
| Training and model risks (poisoning, model exfiltration) | `SUP`, `EXT`, `DS`, `TRN`, `MDL` |
| Retrieval risks (vector store, conversation bleed) | `EMB`, `VDB`, `CTX`, `CCH` |
| Agent risks (credentials, tools, data gateways) | `IDN`, `AGT`, `MEM`, `SYS`, `DBS` |
| Exhaust risks (telemetry, resilience) | Panel 5 filled: `LOG`, `CCH`, `BKP` |
| Risks with no attacker (shadow AI, governance, compliance, labelers) | No `ATK`; `PRV`, `REG` or `LBL` carry the risk badges |

## Checklist

- [ ] The diagram was generated by `gds_diagram.py`, not edited by hand
- [ ] Every element is a standard ID, or an entry-specific ID starting with `X` (at most three)
- [ ] Cards are in flow order within each stage
- [ ] Risk points are numbered left to right, at most five
- [ ] Every control ID exists in the entry's mitigation tables
- [ ] At most three cards have a red border
- [ ] The "at a glance" values match the entry's Profile
- [ ] No text is cut off or overlapping in the rendered image
- [ ] The `description` is filled in

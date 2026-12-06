# Week 2 execution plan (7 Dec – 13 Dec 2026 → 1st Review on 15 Dec 2026)

**Primary Academic Milestone:** **1st Review on Tuesday, 15 Dec 2026** — requires the **Analysis & Design Phase Document** (Flowcharts, DFDs, UML Diagrams, Database Design, Screen Designs, SRS) **duly signed by the guide**, alongside technical carryovers from Week 1.

Detailed member sheets are in `docs/week_tasks/Week2_Tasks_*.md`.

## Week 2 Day 1 (Monday, 7 Dec 2026) kickoff

| Owner | Day 1 Focus |
|---|---|
| **Anne Mukesh Balaji** | Confirm Review 1 doc format; draft System Architecture & Methodology Flowchart and UML Class Diagram (`src/model.py`, `src/chunking.py`, `src/line_mapping.py`, `src/explain.py`); verify `mukesh/model-setup` branch. |
| **Cheepurapalli Siva Panduranga** | Draft DFD Level 0 & Level 1 and Data Cleaning / Line-Label Activity Diagram; inspect first 10 of 20 human-review cases in `docs/bigvul_line_label_sample.json`; prepare baseline comparison table. |
| **Jada Bhanusri** | Draft ER Diagram (CVEfixes/Unified dataset + scan-results DB) and Schema Data Dictionary tables; retry `CVEfixes_v1.0.8.zip` download via browser/alt network; package `docs/label_scheme.md` for guide review. |
| **Dasi Suryaprakashkumar** | Set up Master Analysis & Design Doc template with guide signature page; draft UML Use Case Diagram; design Screens 1–2 (Repo Scan Input & Dashboard); verify GitHub collaborator access for all 4 members. |

## Priority execution table (Week 2 technical + design deliverables)

| Priority | Owner | Work | Exit evidence |
|---:|---|---|---|
| 1 | All (coord. Dasi) | Complete Analysis & Design Document (Flowcharts, DFDs, UML Use Case/Class/Sequence/Activity, ER/Database Design, 4 UI Screen Designs, SRS) and get guide signature by Sun 13 Dec. | Print-ready Analysis & Design Document **duly signed by the guide** + Review 1 PPT. |
| 2 | Jada | Reacquire `CVEfixes_v1.0.8.zip` (browser/alt network), import SQL dump, export vulnerable C/C++ methods, inspect missing CWE/CVSS coverage, and merge all three sources. | Import report, C/C++ CSV, `03_devign_cvefixes_exploration.ipynb`, regenerated three-source splits with 0 overlap. |
| 3 | Siva + Jada + guide | Review all 20 candidate line-label cases in `docs/bigvul_line_label_sample.json` and approve `docs/label_scheme.md` (CWE-16 + CVSS severity bins). | Completed `human_review` entries and guide-approved `docs/label_scheme.md`. |
| 4 | Anne | Finalize Sequence Diagrams & Model Design spec; scale chunk-aware multi-task CodeBERT training on unified splits once 3-source dataset is ready. | Training log with per-task losses, validation function metrics, checkpoint metadata, and curve plots. |
| 5 | All members | Push member branches (`<name>/<task>`), review PRs, run fresh GitHub-clone setup verification (`docs/setup_verification.md`), and rehearse Dec 15 Review 1 demo. | Verified PR URLs/reviewer, fresh-clone test log, and Review 1 rehearsal notes. |

## Guardrails

- Keep raw archives, restored databases, processed datasets, and model checkpoints out of Git.
- Never infer missing Devign CWE/severity/line labels.
- Keep test data untouched during tuning; run a final test evaluation only after model choices are frozen.
- Report attention as a visualization, not a causal explanation.
- Record blockers and actual results, not planned results, in the weekly report.

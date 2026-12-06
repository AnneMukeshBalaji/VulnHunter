# VulnHunter dataset data card (current local state)

## Purpose and intended use

Support the submitted proposal's function vulnerability detection, vulnerable-line localization, CWE classification, severity estimation, attention visualization, and repository scanning goals. Model performance and deployment readiness have not been established.

## Source inventory

| Source | Role | Current local status |
|---|---|---|
| BigVul | C/C++ function labels, CVE/CWE, before/after code and patch metadata | Archive verified and cleaned locally; 184,325 rows after deduplication, including 9,571 vulnerable functions. |
| Devign | FFmpeg/QEMU binary function labels | 27,142 cleaned rows: 14,772 label 0 and 12,370 label 1. |
| CVEfixes | Relational CVE/CWE/CVSS and fixing commit/file/method changes | Re-download blocked externally (`zenodo.org` returned HTTP `403 Forbidden`/timeout for this IP); SQL dump not yet imported and C/C++ subset not exported. |

Devign's exported records contain only function code, project, commit ID and binary target; CWE, severity, CVSS and vulnerable-line targets are not inferred. BigVul metadata remains missing where the source does not provide it. [16][7][17]

## Shared schema

`sample_id`, `source`, `source_project`, `source_commit_id`, `cve_id`, `function_code`, `vulnerable`, `vulnerable_lines`, `cwe_id`, `severity`, `cvss_score`, `fix_diff`, `line_label_method`.

## Processing and leakage controls

Function code is normalized for whitespace-insensitive deduplication while preserving literal contents. Conflicting binary-label groups are excluded. BigVul deletion/replacement labels refer to changed pre-fix lines; insertion-only labels are approximate anchors. Sources have different label coverage and retain provenance. The merged 80/10/10 split was generated and read-back verified with zero pairwise sample-ID overlap; see `docs/merged_dataset_report.json`.

## Known limitations

- BigVul source `Score` version/semantics are not uniform; severity bins are project mappings, not asserted canonical labels.
- Assistant-side 20-example line-label spot check found 2 low-confidence deletion cases and all 10 insertion anchors approximate; teammate/guide sign-off remains pending.
- Devign is project-limited and has no CWE, severity, CVSS, fix-diff or line labels in this export.
- CVEfixes has not yet been integrated into the local table (re-download blocked by Zenodo rate-limit/403 from this network).
- Both the 512-example smoke run (`docs/baseline_smoke_512_report.json`) and 5,000-example-per-split frozen baseline (`docs/baseline_5000_report.json`) and 200-function GPU pilot (`docs/anne_gpu_pilot_report.json`) are diagnostic references; full-dataset fine-tuned metrics, licensing review, and deployment validation remain pending.

## Sources

[7] https://github.com/secureIT-project/CVEfixes — CVEfixes official repository
[16] https://papers.nips.cc/paper/2019/hash/49265d2447bc3bbfe9e76306ce40a31f-Abstract.html — Devign, NeurIPS 2019
[17] https://arxiv.org/abs/2107.08760 — CVEfixes paper

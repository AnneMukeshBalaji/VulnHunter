# Devign and CVEfixes exploration

## Devign

The Devign raw JSON contains 27,318 records with `project`, `commit_id`, `func`, and `target`: 14,858 non-vulnerable and 12,460 vulnerable functions across FFmpeg (9,769) and QEMU (17,549). The source export does not supply CWE, CVSS/severity, or vulnerable-line labels.[16]

The converter wrote `data/processed/devign.csv` using the shared schema: 27,142 rows (14,772 label 0; 12,370 label 1), skipping 90 same-label duplicate rows and excluding 86 normalized-function groups with conflicting labels (172 rows). See `docs/devign_cleaning_report.json`.

## CVEfixes

CVEfixes is a relational dataset connecting CVE records to fixes, commits, repositories, file changes, method changes, and CWE classifications. The local collection-code data dictionary describes CVSS fields in `cve`, commit hashes in `fixes`/`commits`, changed-file diffs and language in `file_change`, function code/line bounds and `before_change` in `method_change`, and CVE-to-CWE links in `cwe_classification`.[7][17]

The official release README identifies v1.0.8 and distributes the dataset via Zenodo, separately from the collection-code repository.[7][3] The full archive is now downloaded in scratch and verified against the official Zenodo metadata: 12,708,711,268 bytes, MD5 `4586a358977acfa4c60b1a2cdd096221`, and ZIP CRC passes. It contains a 12.66 GB compressed SQL dump; the SQLite database has not yet been imported.

`src.cvefixes_export.py` implements a SQLite-to-shared-CSV exporter for vulnerable C/C++ methods, carrying CVE, CWE, CVSS score/severity, source project, fix commit, diff, and pre-fix function code. It leaves exact vulnerable-line targets blank rather than inferring them from method presence. A synthetic-schema unit test passes, but no real C/C++ export/counts are verified until the SQL dump is imported.

## Source comparison

| Source | Current useful labels | Granularity | Key limitation |
|---|---|---|---|
| BigVul | Binary vulnerability, CWE, score, fix/code fields | Function | Score version is not consistently explicit in the function table |
| Devign | Binary function label | Function | No CWE, CVSS, or line target in the used JSON export |
| CVEfixes | CVE/CWE/CVSS, fix commit, changed files/methods | Commit/file/method relational records | Requires database joins and a language filter before mapping to function samples |

## Sources

[3] https://zenodo.org/records/13118970 — CVEfixes dataset v1.0.8
[7] https://github.com/secureIT-project/CVEfixes — CVEfixes official repository
[16] https://papers.nips.cc/paper/2019/hash/49265d2447bc3bbfe9e76306ce40a31f-Abstract.html — Devign, NeurIPS 2019
[17] https://arxiv.org/abs/2107.08760 — CVEfixes paper

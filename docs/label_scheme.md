# VulnHunter label scheme (draft v1)

## Function-level vulnerability
`vulnerable` is binary: 1 = vulnerable before the fix; 0 = non-vulnerable. Preserve the source label and provenance. Devign supplies only this binary label in the JSON export.[16]

## CWE head
Use a 16-class vocabulary: the 15 most frequent CWE IDs among vulnerable BigVul rows in the initial exploration, plus `Other`:

| Index | CWE ID | Index | CWE ID |
|---:|---|---:|---|
| 0 | CWE-119 | 8 | CWE-190 |
| 1 | CWE-20 | 9 | CWE-362 |
| 2 | CWE-399 | 10 | CWE-476 |
| 3 | CWE-125 | 11 | CWE-787 |
| 4 | CWE-264 | 12 | CWE-284 |
| 5 | CWE-200 | 13 | CWE-254 |
| 6 | CWE-189 | 14 | CWE-310 |
| 7 | CWE-416 | 15 | Other |

The vocabulary is a **dataset-derived draft**, not a taxonomy of all weaknesses. Retain the original CWE IDs in `cwe_id`; map any valid ID outside the selected list to `Other`. Missing or malformed CWE stays unlabeled and is masked from the CWE loss. When a record has multiple CWE IDs, retain the full list and use a multi-hot target; do not silently choose one.

## Severity head
Canonical output classes: `Low`, `Medium`, `High`, `Critical`. For a numeric score with a known numeric scale from 0–10, the current project binning is: `(0,4)` Low, `[4,7)` Medium, `[7,9)` High, `[9,10]` Critical; zero/missing is unlabeled. This is a project mapping, not a claim that every source uses the same CVSS version or severity semantics. Prefer a supplied source severity label and preserve the original score/version when available. BigVul's `Score` field is kept unchanged and its version is not consistently explicit in the function table; therefore derived bins must be tagged as project-derived, not official CVSS labels.[6][14]

## Line localization
Line numbers are 1-based and relative to the pre-fix function text. Deleted/replaced pre-fix lines are direct diff-derived targets. An insertion-only fix has no deleted old line; any nearest-line anchor is approximate and must be tagged `inserted_fix_anchor`. Missing before/after code and unchanged functions are not given fabricated line targets.

## Loss masks and provenance
- Detection: train on all valid binary labels.
- Localization: only train where a line target exists; flag approximate anchors so they can be excluded or separately weighted in evaluation.
- CWE/severity: mask absent labels; keep source and derivation metadata.
- Never infer CWE or severity for Devign records that do not provide them.

## Sources

[6] https://doi.org/10.1145/3379597.3387501 — Big-Vul MSR 2020 paper
[14] https://github.com/kchabra/Big-Vul — Big-Vul dataset release repository
[16] https://papers.nips.cc/paper/2019/hash/49265d2447bc3bbfe9e76306ce40a31f-Abstract.html — Devign, NeurIPS 2019

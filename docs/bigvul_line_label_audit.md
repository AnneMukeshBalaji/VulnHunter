# BigVul 20-example line-label spot check

**Reviewer:** assistant-side visual spot check of a deterministic-seed sample from the downloaded source; this is not a teammate's sign-off. Samples were selected from vulnerable functions with short before/after bodies, 10 per derivation method. The check compared each pre-fix label with the displayed before/after diff. It is a small diagnostic sample, not a statistically representative quality estimate.

## Deleted/replaced lines (10)

| # | Project / CVE | Derived pre-fix lines | Spot-check result |
|---:|---|---|---|
| 1 | Chrome / CVE-2018-6111 | 4 | Matches the replaced constructor member initializer. |
| 2 | Chrome / CVE-2016-1636 | 2–3 | Matches the operations newly guarded by a null check; context makes the retained lines security-relevant. |
| 3 | Chrome / CVE-2017-5104 | 2 | Matches the changed null-check expression. |
| 4 | krb5 / CVE-2015-2695 | 6–10 | Matches the replaced context-import logic. |
| 5 | U-Boot / CVE-2019-13106 | 6–8 | Matches arithmetic lines changed to use the corrected shift parameter. |
| 6 | Chrome / CVE-2017-5077 | 5–6 | Matches a source-expression simplification; security relevance is not independently inferable from this function diff alone. |
| 7 | Linux / CVE-2017-15951 | 7 | Matches the changed key-state predicate. |
| 8 | Chrome / CVE-2015-6787 | 2–3 | Diff removes the returned expression and closing brace; the function-extraction boundary is ambiguous. Mark low-confidence. |
| 9 | Chrome / CVE not present in row | 2 | Matches the changed offset expression. |
| 10 | Android / CVE-2016-1621 | 2–4 | Diff removes the complete short body; likely incomplete/extraction-boundary case. Mark low-confidence. |

**Outcome:** 8/10 labels visually aligned with a changed pre-fix expression or guarded operation; 2/10 should be excluded or separately reviewed because the hunk removes a tiny/complete extracted function body. This is a spot-check judgment, not a ground-truth accuracy estimate.

## Insertion-only anchors (10)

| # | Project / CVE | Approximate old-line anchor | Spot-check result |
|---:|---|---:|---|
| 1 | Chrome / CVE-2011-2789 | 2 | Anchor points to constructor initializer context; the inserted call has no exact old line. |
| 2 | Chrome / CVE not present in row | 5 | Anchor is a blank old line. |
| 3 | FFmpeg / CVE-2017-9990 | 5 | Anchor is a blank old line preceding inserted cleanup. |
| 4 | libtiff / CVE-2014-8130 | 2 | Anchor is the opening brace; no exact old vulnerable line. |
| 5 | Chrome / CVE-2012-2895 | 3 | Anchor is a prior expression line; insertion location is nearby but not an exact vulnerability label. |
| 6 | Chrome / CVE-2011-2790 | 2 | Anchor is an opening brace. |
| 7 | Chrome / CVE-2018-6061 | 1 | Anchor is a function-signature line. |
| 8 | Chrome / CVE-2012-5148 | 1 | Anchor is the old function signature. |
| 9 | Chrome / CVE not present in row | 1 | Anchor is a function-signature line. |
| 10 | Chrome / CVE-2011-2804 | 1 | Anchor is a function-signature line. |

**Outcome:** all 10 behaved as approximate insertion locations; none can be treated as an exact pre-fix vulnerable line. Keep insertion anchors out of exact line-localization evaluation unless future manual annotations resolve them.

## Decision

The current pipeline correctly distinguishes `deleted_or_replaced` from `inserted_fix_anchor`, but line targets remain noisy. Keep low-confidence deletion cases and all insertion-only cases flagged for review; report the 9,556 labeled-vulnerable count as derived-label coverage, not verified ground truth. A project teammate/guide should review before publication or model evaluation.

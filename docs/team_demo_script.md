# Sunday team demo run card

**Presenter:** Anne Mukesh Balaji. **Audience:** all members and Mrs. T Naga Jyothi. **Suggested length:** 10–12 minutes. This is a script for a future meeting; it is not evidence that a demo or review occurred.

## Flow

1. **Project scope (1 min):** show the submitted PPT and the four deliverables: function detection, vulnerable-line localization, CWE/severity classification, and repository scanning with chunking.
2. **Data status (2 min):** show `docs/bigvul_cleaning_report.json`, `docs/devign_cleaning_report.json`, and `docs/merged_dataset_report.json`. Clarify that the existing split is BigVul+Devign only; the verified CVEfixes archive still needs SQL import and C/C++ export.
3. **Model and chunking (2 min):** show `src/model.py`, `src/chunking.py`, and `docs/chunking_strategy.md`. Distinguish a tested component from a trained model.
4. **Repository pipeline (2 min):** show `src/clone_repo.py`, `src/extract_functions.py`, and prior scan counts in `docs/repo_extraction_demo.md`. The updated C++ grammar path is unexecuted and needs a fresh scan.
5. **Evidence and limits (2 min):** present the 512-sample baseline and 200-function detection-only overfit as diagnostics only. Do not call either final performance. State that the latest code/docs changes were intentionally not run at the user's request.
6. **Decisions and owners (2–3 min):** confirm PyTorch CUDA availability in the project environment, CVEfixes import, target CWE/severity bins, line-label audit sign-off, and GitHub PR reviewers.

## Demo readiness checklist

- [ ] Confirm `nvidia-smi` and `torch.cuda.is_available()` on the actual laptop.
- [ ] Install the current requirements and run the current test suite.
- [ ] Restore/export CVEfixes and regenerate the three-source unified split.
- [ ] Run the baseline/trainer and present saved reports, if hardware allows.
- [ ] Collect guide feedback and record the decisions/action owners in `docs/weekly_report.md`.

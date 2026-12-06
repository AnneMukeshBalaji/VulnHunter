# VulnHunter

**VulnHunter: Automated Vulnerability Detection and Localization in Source Code using CodeBERT**

Final-year project under **Mrs. T Naga Jyothi**, Assistant Professor, Computer Science and Engineering.

## Team
- Anne Mukesh Balaji (238T1A0511) — CodeBERT model and training
- Cheepurapalli Siva Panduranga (248T5A0501) — BigVul processing and baseline
- Jada Bhanusri (238T1A0559) — Devign, CVEfixes, labels, unified dataset
- Dasi Suryaprakashkumar (238T1A0531) — repository scanner and documentation

## Project summary
The submitted project proposal describes a multi-head CodeBERT system that detects vulnerable functions, localizes vulnerable lines, predicts CWE type and severity, and provides attention-based explanations. The planned pipeline scans GitHub repositories, chunks long functions to fit the encoder, and compares fine-tuned predictions against a frozen-CodeBERT-embedding baseline. These are project goals; performance or completion claims require measured evidence.

## Layout
- `src/` model, data preparation, line mapping and repository scanning modules
- `tests/` unit tests
- `notebooks/` experiments
- `data/raw/` and `data/processed/` local datasets (ignored by Git)
- `models/` checkpoints (ignored by Git)
- `docs/week_tasks/` the original team task sheets
- `docs/week1_task_matrix.md`, `docs/week1_completion_status.md`, `docs/week1_execution_flow.md`, `docs/anne_mukesh_status.md`, `docs/week2_plan.md`, `docs/team_demo_script.md` track deliverables and future review steps; planned activities are not claimed as completed

## Setup
```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

For CPU-only hosts, install the CPU build with:
```bash
python -m pip install -r requirements-cpu.txt
```
For CUDA training, install the PyTorch build that matches the host's supported driver/runtime from the official PyTorch selector. The OS currently detects the RTX 4060, but PyTorch CUDA availability has not yet been verified in the project environment.

```bash
python -m unittest discover -s tests -v
```

## Contributor branch workflow

Replace `<repo-url>` with the repository URL supplied by a team owner; remote access and collaborator permissions are not verified from this working copy.
```bash
REPO_URL="paste-the-team-repo-url-here"
git clone "$REPO_URL" VulnHunter
cd VulnHunter
git switch -c mukesh/model-setup   # use <name>/<task> for each contributor
# after reviewing your changes:
git add path/to/your-files
git commit -m "Describe the focused change"
git push -u origin mukesh/model-setup
```
Open a pull request and request one teammate review. Never add `data/` or `models/` contents to a commit; both are ignored.

BigVul prep (after placing the source CSV at `data/raw/MSR_data_cleaned.csv`):
```bash
python -m src.bigvul_prepare data/raw/MSR_data_cleaned.csv data/processed/bigvul.csv --report docs/bigvul_cleaning_report.json
```

Devign prep (after obtaining the JSON export):
```bash
python -m src.devign_prepare data/raw/devign.json data/processed/devign.csv --report docs/devign_cleaning_report.json
```

CVEfixes restore and C/C++ export (requires the downloaded archive and `sqlite3` CLI):
```bash
python -m src.import_cvefixes_dump "$HOME/.hermes/cache/scratch/CVEfixes_v1.0.8_aria2.zip" data/raw/CVEfixes_v1.0.8.db
python -m src.cvefixes_export data/raw/CVEfixes_v1.0.8.db --output data/processed/cvefixes_c_cpp.csv --report docs/cvefixes_cleaning_report.json
python -m src.merge_data data/processed/bigvul.csv data/processed/devign.csv data/processed/cvefixes_c_cpp.csv --merged data/processed/unified.csv --split-dir data/processed/splits --report docs/merged_dataset_report.json --seed 42
```

Create a deterministic 100-row line-label sample and 20 human-review candidates (the generated candidate report does not mark human review complete):
```bash
python -m src.line_labels data/raw/MSR_data_cleaned.csv --output docs/bigvul_line_label_sample.json --sample-size 100 --review-size 20 --seed 42
```

## Scan and extract functions from three public C/C++ repositories

The commands create the output JSON with function code, names, source paths, line ranges, and any extraction failures. Existing clone destinations are not overwritten. No new scan output was generated in this no-run pass.
```bash
python -m src.clone_repo https://github.com/antirez/kilo.git data/repos/kilo
python -m src.clone_repo https://github.com/benhoyt/inih.git data/repos/inih
python -m src.clone_repo https://github.com/rxi/lite.git data/repos/lite
python -m src.extract_functions data/repos/kilo data/repos/inih data/repos/lite/src --output data/sample_functions.json
```

Measure actual CodeBERT token lengths after cleaning and create a merged split:
```bash
python -m src.measure_token_lengths data/processed/bigvul.csv --output docs/token_length_report.json
python -m src.merge_data data/processed/bigvul.csv data/processed/devign.csv \
  --merged data/processed/unified.csv --split-dir data/processed/splits \
  --report docs/merged_dataset_report.json --seed 42
```

Run CPU/GPU CodeBERT smoke and attention demos:
```bash
python scripts/smoke_codebert.py
python -m scripts.attention_demo
```

Run the 5,000-function-per-split frozen baseline and unified multitask training only when ready. The OS currently detects the RTX 4060, but PyTorch CUDA still needs a runtime probe. The pilot trains on at most 200 functions and validates on at most 200; it is not a final evaluation. The trainer writes checkpoints under ignored `models/` and avoids the held-out test split:
```bash
python -m src.train_unified --train data/processed/splits/train.csv --validation data/processed/splits/validation.csv --epochs 5 --batch-size 1 --max-train-functions 200 --max-validation-functions 200 --require-cuda --checkpoint models/anne_gpu_pilot.pt --report docs/anne_gpu_pilot_report.json
python -m src.frozen_baseline --max-examples 5000 --output docs/baseline_5000_report.json
python -m src.train_unified --train data/processed/splits/train.csv --validation data/processed/splits/validation.csv --epochs 1 --batch-size 1 --require-cuda --checkpoint models/unified_codebert.pt --report docs/unified_training_report.json
```

Notebook run cards: `01_codebert_setup.ipynb`, `02_bigvul_exploration.ipynb`, `03_devign_cvefixes_exploration.ipynb`, `04_label_imbalance.ipynb`, `05_frozen_baseline.ipynb`, `06_unified_training.ipynb`, `07_training_curves.ipynb`, and `08_anne_gpu_pilot.ipynb`. The new run cards are intentionally unexecuted; inspect the required inputs and hardware before enabling their run cells.

Use one branch per contributor with the pattern `<name>/<task>`; keep work focused, run tests, open a pull request, and request one teammate review. Collaborator access and remote pushes must be confirmed directly in GitHub; local artifacts alone do not verify them.

## Scope authority
The submitted 10-slide deck, `VulnHunter_Project_PPT_10_slides_v2.pptx`, is copied beside the repository as the project baseline. Archived chat notes are historical context; follow only ideas that appear in the submitted proposal or are later confirmed by the team.

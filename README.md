# VulnHunter | Offline research

C/C++ benchmark experiments with CodeBERT using BigVul and Devign. This snapshot covers dataset preparation, split checks, model experiments and offline evaluation. It excludes the live application, datasets, weights, generated reports and academic documents.

## Setup and tests

From the repository root, with Python and pip installed:

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q tests
```

Use `requirements-cpu.txt` instead for CPU-only environments. The source modules live in `src/`, utilities in `scripts/`, and experiment notebooks in `notebooks/`. Notebook outputs are omitted. Supply your own licensed inputs in `data/`; model and report outputs stay local in `models/` and `reports/`.

## Interpretation

Function-level splits may share commits and related code. Results do not establish performance on unseen projects. Predictions are probabilistic; attention is a heuristic, not a causal explanation.

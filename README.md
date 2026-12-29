# VulnHunter | Offline research

## Run after cloning

On Linux with Python 3.14, `venv`, GNU Make and `uv`, run from the repository root:

```sh
make demo
make check
```

The demo installs NumPy and Matplotlib; `make check` also downloads CPU dependencies into `.venv-offline/` without touching your existing Python environment. Later runs reuse it. `make demo` regenerates four charts in `reports/demo/` from the included aggregate experiment results. This is a replay of measured results, **not** new inference. `make check` runs the offline test suite, including model wiring with a small test encoder. Neither command requires a GPU, dataset, checkpoint or API key.

For a quick check with Python alone, run `python3 -m unittest discover -s tests -p test_line_labels.py -v`.

## What's included

- `src/` and `tests/`: C/C++ benchmark preprocessing, split checks, model experiments, evaluation and tests.
- `scripts/` and `examples/metrics/`: plotting utilities and selected aggregate fields from saved training, evaluation and baseline reports.
- `notebooks/`: research notebooks without saved outputs. Some require additional inputs or a notebook environment.

Full experiments require separately obtained BigVul and Devign data, a compatible checkpoint and cached CodeBERT assets. Keep local inputs under `data/`, weights under `models/` and generated results under `reports/`. This release excludes the live application and academic documents.

## Reading the charts

The classical baseline uses a smaller sample than the full model evaluation. Treat comparisons as descriptive. The test split has 10.3% positives, and 95.49% of test rows share a commit with training. These results do not establish performance on unseen repositories. Predictions are probabilistic and attention is a heuristic, not a causal explanation.

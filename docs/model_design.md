# CodeBERT multi-task model design (implementation draft)

`src/model.py` accepts a shared transformer encoder and applies four heads: binary function detection, per-token line localization, multi-label CWE classification, and four-bin severity classification. Each row is one CodeBERT chunk; max aggregation across chunks is a function-level evaluation operation, not part of the current model forward pass.

`src/train_unified.py` and the run notebooks now provide a validation-only training path and loss-charting run card. These files were written after the historical verification run and were not executed. The 200-function CPU detection-only diagnostic remains a prior run; it is not the new multi-task training result.

A separate real CodeBERT CPU forward pass succeeded. A 200-function balanced CPU detection-only overfit diagnostic ran for five epochs: train loss fell from 0.695 to 0.093 and training accuracy reached 97%; the local diagnostic checkpoint is `models/overfit_200.pt`, with details in `docs/overfit_200_report.json`. This is a plumbing check, not a validation/test metric, joint-task training, or final checkpoint.

The OS now enumerates an NVIDIA GeForce RTX 4060 Laptop GPU and `nvidia-smi` reports 8,188 MiB; the PyTorch CUDA probe and all GPU training remain unrun. `notebooks/08_anne_gpu_pilot.ipynb` is a capped, unexecuted pilot run card. The full unified-data training run, checkpoint, and metrics are still pending. Confirm label coverage, tune weights on training data only, evaluate chunk-pooled function detection and line metrics, and store checkpoint metadata with source hashes and model/tokenizer IDs. Attention weights remain visualizations, not causal explanations.

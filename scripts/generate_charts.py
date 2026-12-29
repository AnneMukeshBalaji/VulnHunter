"""Generate publication/PPT PNG charts directly from saved JSON reports."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def _style() -> None:
    plt.rcParams.update({
        "figure.facecolor": "#0f172a",
        "axes.facecolor": "#1e293b",
        "axes.edgecolor": "#475569",
        "axes.labelcolor": "#e2e8f0",
        "text.color": "#e2e8f0",
        "xtick.color": "#cbd5e1",
        "ytick.color": "#cbd5e1",
        "grid.color": "#334155",
        "grid.alpha": 0.6,
        "savefig.facecolor": "#0f172a",
        "savefig.edgecolor": "#0f172a",
        "font.size": 10,
    })


def generate_all_charts(reports_dir: Path = Path("reports"), out_dir: Path = Path("reports/charts")) -> list[Path]:
    _style()
    out_dir.mkdir(parents=True, exist_ok=True)
    train_rep = json.loads((reports_dir / "unified_training_report.json").read_text(encoding="utf-8"))
    test_rep = json.loads((reports_dir / "final_test_evaluation_report.json").read_text(encoding="utf-8"))
    base_rep = json.loads((reports_dir / "baseline_5000_report.json").read_text(encoding="utf-8"))
    written: list[Path] = []

    # 1. Training losses & validation metrics
    hist = train_rep["history"]
    epochs = [h["epoch"] for h in hist]
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))
    ax = axes[0]
    for task, color in [
        ("total", "#f8fafc"),
        ("detection", "#38bdf8"),
        ("cwe", "#a78bfa"),
        ("severity", "#fbbf24"),
        ("line", "#34d399"),
    ]:
        ax.plot(epochs, [h["train_chunk_losses"][task] for h in hist], marker="o", linewidth=2.2, label=task, color=color)
    ax.set_title("Training Chunk Loss by Task")
    ax.set_xlabel("Epoch")
    ax.set_ylabel("Weighted Masked Loss")
    ax.set_xticks(epochs)
    ax.grid(True)
    ax.legend(frameon=False, fontsize=9)

    ax = axes[1]
    for key, label, color in [
        ("pr_auc", "PR-AUC (ckpt selector)", "#38bdf8"),
        ("roc_auc", "ROC-AUC", "#34d399"),
        ("f1", "F1 (t=0.5)", "#fbbf24"),
        ("recall", "Recall (t=0.5)", "#f87171"),
        ("precision", "Precision (t=0.5)", "#a78bfa"),
    ]:
        ax.plot(epochs, [h["validation_function_metrics"][key] for h in hist], marker="o", linewidth=2.2, label=label, color=color)
    ax.axvline(1, linestyle="--", color="#38bdf8", alpha=0.5, label="Selected epoch (1)")
    ax.set_title("Validation Detection Metrics (21,092 fns)")
    ax.set_xlabel("Epoch")
    ax.set_ylabel("Score")
    ax.set_ylim(0.35, 1.02)
    ax.set_xticks(epochs)
    ax.grid(True)
    ax.legend(frameon=False, fontsize=8, loc="lower right")
    fig.suptitle("VulnHunter — Full-Split Multi-Task Training (Cloud Tesla T4)", fontsize=13, fontweight="bold")
    fig.tight_layout()
    p1 = out_dir / "training_curves.png"
    fig.savefig(p1, dpi=180)
    plt.close(fig)
    written.append(p1)

    # 2. Detection vs baselines
    det = test_rep["detection"]
    maj = det["majority_all_zero_baseline"]
    lr = base_rep["test_metrics"]["logistic_regression"]
    rf = base_rep["test_metrics"]["random_forest"]
    metrics = ["precision", "recall", "f1", "pr_auc", "roc_auc"]
    labels = ["Precision", "Recall", "F1", "PR-AUC", "ROC-AUC"]
    series = [
        ("Majority all-zero (21k)", [0.0, 0.0, 0.0, maj["pr_auc_random_baseline"], 0.5], "#64748b"),
        ("Frozen CodeBERT + RF (5k)", [rf["precision"], rf["recall"], rf["f1"], rf["pr_auc"], rf["roc_auc"]], "#fbbf24"),
        ("Frozen CodeBERT + LR (5k)", [lr["precision"], lr["recall"], lr["f1"], lr["pr_auc"], lr["roc_auc"]], "#a78bfa"),
        ("VulnHunter (21k, t=0.83)", [det[m] for m in metrics], "#38bdf8"),
    ]
    x = np.arange(len(metrics))
    w = 0.2
    fig, ax = plt.subplots(figsize=(10.5, 5.2))
    for idx, (name, vals, color) in enumerate(series):
        bars = ax.bar(x + (idx - 1.5) * w, vals, w, label=name, color=color)
        for b, v in zip(bars, vals):
            if v > 0.02:
                ax.text(b.get_x() + b.get_width() / 2, v + 0.015, f"{v:.2f}", ha="center", va="bottom", fontsize=7.5)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 1.1)
    ax.set_ylabel("Score")
    ax.set_title("Test Detection vs Baselines\n(Note: Frozen baselines = 5,000-row sample truncated at 512; VulnHunter = 21,092 chunked)", fontsize=11, fontweight="bold")
    ax.grid(True, axis="y")
    ax.legend(frameon=False, ncol=2, loc="upper left", fontsize=9)
    fig.tight_layout()
    p2 = out_dir / "detection_vs_baseline.png"
    fig.savefig(p2, dpi=180)
    plt.close(fig)
    written.append(p2)

    # 3. Exact line localization: line_head vs Attention vs Random
    loc = test_rep["localization"]["exact_deleted_or_replaced"]
    lh = loc["line_head"]
    att = loc["attention_baseline"]
    rnd = lh["random_baseline"]
    loc_keys = ["top1_accuracy", "top3_accuracy", "top5_accuracy", "top10_accuracy", "recall_at_20pct_loc"]
    loc_labels = ["Top-1", "Top-3", "Top-5", "Top-10", "Recall@20% LOC"]
    x = np.arange(len(loc_keys))
    w = 0.25
    fig, ax = plt.subplots(figsize=(10, 5.2))
    for idx, (name, vals, color) in enumerate([
        ("Random baseline", [rnd[k] for k in loc_keys], "#64748b"),
        ("Attention heuristic (LineVul-style)", [att[k] for k in loc_keys], "#f87171"),
        ("Trained line_head (VulnHunter)", [lh[k] for k in loc_keys], "#34d399"),
    ]):
        bars = ax.bar(x + (idx - 1) * w, vals, w, label=name, color=color)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.015, f"{v:.1%}", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels(loc_labels)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Accuracy / Recall")
    align = test_rep["localization"]["line_head_vs_attention_alignment"]
    ax.set_title(
        f"Exact Line Localization ({lh['function_count']} deleted_or_replaced test fns)\n"
        f"Median IFA: line_head={lh['median_ifa']} vs attn={att['median_ifa']} | "
        f"Spearman(line_head, attn)={align['mean_spearman']} (heuristic only)",
        fontsize=11,
        fontweight="bold",
    )
    ax.grid(True, axis="y")
    ax.legend(frameon=False, loc="upper left", fontsize=9)
    fig.tight_layout()
    p3 = out_dir / "localization_comparison.png"
    fig.savefig(p3, dpi=180)
    plt.close(fig)
    written.append(p3)

    # 4. Severity confusion matrix + CWE per-class F1
    sev = test_rep["severity"]
    cwe = test_rep["cwe"]
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.2))
    cm = np.asarray(sev["confusion_matrix"], dtype=float)
    cm_norm = cm / np.maximum(cm.sum(axis=1, keepdims=True), 1.0)
    im = axes[0].imshow(cm_norm, cmap="Blues", vmin=0, vmax=1)
    axes[0].set_xticks(range(4))
    axes[0].set_yticks(range(4))
    axes[0].set_xticklabels(sev["labels"])
    axes[0].set_yticklabels(sev["labels"])
    axes[0].set_xlabel("Predicted")
    axes[0].set_ylabel("True")
    axes[0].set_title(f"Severity Confusion Matrix (N={sev['sample_count']:,}, acc={sev['accuracy']:.3f})")
    for i in range(4):
        for j in range(4):
            color = "#f8fafc" if cm_norm[i, j] > 0.45 else "#0f172a"
            axes[0].text(j, i, f"{int(cm[i, j])}\n({cm_norm[i, j]:.0%})", ha="center", va="center", fontsize=8, color=color)
    fig.colorbar(im, ax=axes[0], fraction=0.046, pad=0.04)

    items = sorted(cwe["per_class"].items(), key=lambda kv: kv[1]["f1"])
    names = [k for k, _ in items]
    f1s = [v["f1"] for _, v in items]
    y = np.arange(len(names))
    axes[1].barh(y, f1s, color="#a78bfa")
    axes[1].set_yticks(y)
    axes[1].set_yticklabels(names, fontsize=8.5)
    axes[1].set_xlim(0, 0.7)
    axes[1].set_xlabel("F1 Score (threshold=0.5)")
    axes[1].set_title(
        f"CWE Per-Class F1 (N={cwe['sample_count']:,})\n"
        f"Top-1={cwe['top1_accuracy']:.3f} | Top-3={cwe['top3_accuracy']:.3f} | Macro F1={cwe['macro_f1']:.3f}"
    )
    axes[1].grid(True, axis="x")
    for idx, v in enumerate(f1s):
        axes[1].text(v + 0.01, idx, f"{v:.2f}", va="center", fontsize=7.5)
    fig.tight_layout()
    p4 = out_dir / "cwe_severity_metrics.png"
    fig.savefig(p4, dpi=180)
    plt.close(fig)
    written.append(p4)
    return written


if __name__ == "__main__":
    paths = generate_all_charts()
    for p in paths:
        print(f"WROTE: {p} ({p.stat().st_size} bytes)")

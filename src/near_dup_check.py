"""Near-duplicate and cross-split metadata leakage audit across CSV splits.

Checks four signals between train, validation, and test splits:
1. Exact normalized-token SHA-256 overlap (re-verifies split isolation).
2. Identifier/literal-abstracted hash overlap (catches renamed-variable clones).
3. Token 5-gram Jaccard similarity via pure-Python MinHash LSH (near-duplicates).
4. Shared source_project, source_commit_id, and cve_id counts (contextual leakage).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from src.devign_prepare import normalize_function

_C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if", "inline",
    "int", "long", "register", "restrict", "return", "short", "signed", "sizeof",
    "static", "struct", "switch", "typedef", "union", "unsigned", "void",
    "volatile", "while", "class", "namespace", "template", "typename", "public",
    "private", "protected", "virtual", "override", "final", "nullptr", "true",
    "false", "new", "delete", "try", "catch", "throw", "bool", "using", "this",
    "const_cast", "static_cast", "dynamic_cast", "reinterpret_cast", "noexcept",
    "NULL", "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t",
}
_TOK_RE = re.compile(
    r'''(?:u8|u|U|L)?"(?:\\.|[^"\\])*"|(?:u|U|L)?'(?:\\.|[^'\\])*'|[A-Za-z_][A-Za-z_0-9]*|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|>>=|<<=|->|\+\+|--|&&|\|\||==|!=|<=|>=|<<|>>|\+=|-=|\*=|/=|%=|&=|\|=|\^=|##|[^\s]'''
)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z_0-9]*$")
_NUM_RE = re.compile(r"^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")
_PRIME = (1 << 61) - 1


def _hash64(text: str) -> int:
    return int.from_bytes(hashlib.blake2b(text.encode("utf-8"), digest_size=8).digest(), "little")


def abstract_tokens(code: str) -> list[str]:
    """Tokenize C/C++ code while abstracting non-keyword identifiers and literals."""
    out: list[str] = []
    for tok in _TOK_RE.findall(code):
        if tok.startswith(('"', "'", 'L"', 'u"', 'U"', 'u8"', "L'", "u'", "U'")):
            out.append("STR")
        elif _NUM_RE.match(tok):
            out.append("NUM")
        elif _IDENT_RE.match(tok):
            out.append(tok if tok in _C_KEYWORDS else "ID")
        else:
            out.append(tok)
    return out


def _shingles(tokens: list[str], k: int = 5) -> set[int]:
    if len(tokens) < k:
        return {_hash64(" ".join(tokens))} if tokens else set()
    return {_hash64(" ".join(tokens[i:i + k])) for i in range(len(tokens) - k + 1)}


def _minhash_params(num_perm: int, seed: int = 42) -> list[tuple[int, int]]:
    import random
    rng = random.Random(seed)
    return [(rng.randrange(1, _PRIME - 1), rng.randrange(0, _PRIME - 1)) for _ in range(num_perm)]


def _minhash_sig(shingles: set[int], params: list[tuple[int, int]]) -> list[int]:
    if not shingles:
        return [_PRIME] * len(params)
    return [min((a * h + b) % _PRIME for h in shingles) for a, b in params]


def _jaccard_from_sig(a: list[int], b: list[int]) -> float:
    return sum(x == y for x, y in zip(a, b)) / len(a) if a else 0.0


def audit_splits(
    split_paths: dict[str, Path],
    jaccard_threshold: float = 0.80,
    num_perm: int = 32,
    bands: int = 8,
    min_tokens: int = 20,
    max_per_split_lsh: int | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    """Audit exact, identifier-abstracted, MinHash-LSH, and metadata overlaps across splits."""
    if num_perm % bands != 0:
        raise ValueError("num_perm must be divisible by bands")
    csv.field_size_limit(sys.maxsize)
    rows_per_band = num_perm // bands
    params = _minhash_params(num_perm, seed)

    exact_sets: dict[str, set[str]] = {}
    abstract_sets: dict[str, set[str]] = {}
    project_sets: dict[str, set[str]] = {}
    commit_sets: dict[str, set[str]] = {}
    cve_sets: dict[str, set[str]] = {}
    split_counts: dict[str, int] = {}
    lsh_docs: dict[str, list[tuple[str, list[int], int]]] = {}
    buckets: list[dict[int, list[tuple[str, int]]]] = [defaultdict(list) for _ in range(bands)]
    abstract_to_split: dict[str, set[str]] = defaultdict(set)

    # First collect deterministic counts and build LSH index on train (if present).
    for split_name, path in split_paths.items():
        exact: set[str] = set()
        abstract: set[str] = set()
        projects: set[str] = set()
        commits: set[str] = set()
        cves: set[str] = set()
        count = 0
        docs: list[tuple[str, list[int], int]] = []
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            for row in reader:
                code = (row.get("function_code") or "").strip()
                if not code:
                    continue
                count += 1
                sample_id = row.get("sample_id") or f"{split_name}-{count}"
                exact.add(hashlib.sha256(normalize_function(code).encode("utf-8")).hexdigest())
                toks = abstract_tokens(code)
                if len(toks) >= min_tokens:
                    ab_hash = hashlib.sha256(" ".join(toks).encode("utf-8")).hexdigest()
                    abstract.add(ab_hash)
                    abstract_to_split[ab_hash].add(split_name)
                proj = (row.get("source_project") or "").strip()
                commit = (row.get("source_commit_id") or "").strip()
                cve = (row.get("cve_id") or "").strip()
                if proj:
                    projects.add(proj)
                if commit:
                    commits.add(commit)
                if cve:
                    cves.add(cve)
                if split_name == "train":
                    if max_per_split_lsh is not None and len(docs) >= max_per_split_lsh:
                        continue
                    if len(toks) < min_tokens:
                        continue
                    sig = _minhash_sig(_shingles(toks, 5), params)
                    idx = len(docs)
                    docs.append((sample_id, sig, len(toks)))
                    for b in range(bands):
                        chunk = tuple(sig[b * rows_per_band:(b + 1) * rows_per_band])
                        bkey = _hash64(",".join(map(str, chunk)))
                        buckets[b][bkey].append((split_name, idx))
        split_counts[split_name] = count
        exact_sets[split_name] = exact
        abstract_sets[split_name] = abstract
        project_sets[split_name] = projects
        commit_sets[split_name] = commits
        cve_sets[split_name] = cves
        lsh_docs[split_name] = docs

    def _pair_overlaps(sets: dict[str, set[str]]) -> dict[str, int]:
        names = list(sets)
        out: dict[str, int] = {}
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                out[f"{a}_{b}"] = len(sets[a] & sets[b])
        return out

    # Query validation and test against train LSH buckets (skip exact-bucket explosion >200).
    lsh_matches: dict[str, dict[str, Any]] = {}
    train_docs = lsh_docs.get("train", [])
    for eval_split in ("validation", "test"):
        if eval_split not in split_paths:
            continue
        evaluated = 0
        matched_docs = 0
        examples: list[dict[str, Any]] = []
        skipped_short = 0
        capped_buckets = 0
        with split_paths[eval_split].open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            for row in reader:
                code = (row.get("function_code") or "").strip()
                if not code:
                    continue
                if max_per_split_lsh is not None and evaluated >= max_per_split_lsh:
                    break
                toks = abstract_tokens(code)
                if len(toks) < min_tokens:
                    skipped_short += 1
                    continue
                evaluated += 1
                sample_id = row.get("sample_id") or f"{eval_split}-{evaluated}"
                sig = _minhash_sig(_shingles(toks, 5), params)
                candidates: set[int] = set()
                for b in range(bands):
                    chunk = tuple(sig[b * rows_per_band:(b + 1) * rows_per_band])
                    bkey = _hash64(",".join(map(str, chunk)))
                    hits = buckets[b].get(bkey)
                    if not hits:
                        continue
                    if len(hits) > 200:
                        capped_buckets += 1
                        hits = hits[:200]
                    for _, idx in hits:
                        candidates.add(idx)
                best_sim = 0.0
                best_id = ""
                for idx in candidates:
                    t_id, t_sig, _ = train_docs[idx]
                    sim = _jaccard_from_sig(sig, t_sig)
                    if sim > best_sim:
                        best_sim = sim
                        best_id = t_id
                if best_sim >= jaccard_threshold:
                    matched_docs += 1
                    if len(examples) < 10:
                        examples.append({
                            f"{eval_split}_sample_id": sample_id,
                            "train_sample_id": best_id,
                            "estimated_jaccard": round(best_sim, 4),
                        })
        lsh_matches[f"train_{eval_split}"] = {
            "evaluated_functions": evaluated,
            "skipped_under_min_tokens": skipped_short,
            "near_duplicate_count": matched_docs,
            "near_duplicate_rate": round(matched_docs / evaluated, 5) if evaluated else 0.0,
            "jaccard_threshold": jaccard_threshold,
            "capped_bucket_hits": capped_buckets,
            "sample_matches": examples,
        }

    # Count fraction of eval rows whose commit/CVE also appears in train.
    metadata_row_leakage: dict[str, dict[str, Any]] = {}
    train_commits = commit_sets.get("train", set())
    train_cves = cve_sets.get("train", set())
    train_projects = project_sets.get("train", set())
    for eval_split in ("validation", "test"):
        if eval_split not in split_paths:
            continue
        c_total = c_hit = v_total = v_hit = p_total = p_hit = 0
        with split_paths[eval_split].open("r", encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                commit = (row.get("source_commit_id") or "").strip()
                cve = (row.get("cve_id") or "").strip()
                proj = (row.get("source_project") or "").strip()
                if commit:
                    c_total += 1
                    c_hit += int(commit in train_commits)
                if cve:
                    v_total += 1
                    v_hit += int(cve in train_cves)
                if proj:
                    p_total += 1
                    p_hit += int(proj in train_projects)
        metadata_row_leakage[f"train_{eval_split}"] = {
            "project_rows_with_value": p_total,
            "project_rows_seen_in_train": p_hit,
            "project_row_overlap_rate": round(p_hit / p_total, 5) if p_total else 0.0,
            "commit_rows_with_value": c_total,
            "commit_rows_seen_in_train": c_hit,
            "commit_row_overlap_rate": round(c_hit / c_total, 5) if c_total else 0.0,
            "cve_rows_with_value": v_total,
            "cve_rows_seen_in_train": v_hit,
            "cve_row_overlap_rate": round(v_hit / v_total, 5) if v_total else 0.0,
        }

    # Note split-level counts of identifier-abstracted hashes appearing in >=2 splits.
    cross_split_ab_rows: Counter[str] = Counter()
    for ab_hash, splits in abstract_to_split.items():
        if len(splits) > 1:
            cross_split_ab_rows["+".join(sorted(splits))] += 1

    return {
        "split_row_counts": split_counts,
        "min_tokens_for_near_dup": min_tokens,
        "exact_normalized_overlap": _pair_overlaps(exact_sets),
        "identifier_abstracted_hash_overlap": _pair_overlaps(abstract_sets),
        "identifier_abstracted_multi_split_groups": dict(cross_split_ab_rows),
        "unique_project_overlap": _pair_overlaps(project_sets),
        "unique_commit_overlap": _pair_overlaps(commit_sets),
        "unique_cve_overlap": _pair_overlaps(cve_sets),
        "eval_row_metadata_seen_in_train": metadata_row_leakage,
        "minhash_lsh_params": {
            "shingle_k": 5,
            "num_perm": num_perm,
            "bands": bands,
            "rows_per_band": rows_per_band,
            "jaccard_threshold": jaccard_threshold,
            "max_per_split_lsh": max_per_split_lsh,
            "seed": seed,
            "train_docs_indexed": len(train_docs),
        },
        "minhash_lsh_near_duplicates": lsh_matches,
        "methodology_note": (
            "MinHash LSH estimates Jaccard similarity over identifier/literal-abstracted "
            "5-gram token shingles. Bucket hits above 200 are capped for runtime safety; "
            "reported counts are lower-bound diagnostics, not exact all-pairs edit distance."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, default=Path("data/processed/splits/train.csv"))
    parser.add_argument("--validation", type=Path, default=Path("data/processed/splits/validation.csv"))
    parser.add_argument("--test", type=Path, default=Path("data/processed/splits/test.csv"))
    parser.add_argument("--jaccard-threshold", type=float, default=0.80)
    parser.add_argument("--min-tokens", type=int, default=20)
    parser.add_argument("--num-perm", type=int, default=32)
    parser.add_argument("--bands", type=int, default=8)
    parser.add_argument("--max-per-split-lsh", type=int)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, default=Path("reports/near_duplicate_report.json"))
    args = parser.parse_args()

    result = audit_splits(
        {"train": args.train, "validation": args.validation, "test": args.test},
        jaccard_threshold=args.jaccard_threshold,
        num_perm=args.num_perm,
        bands=args.bands,
        min_tokens=args.min_tokens,
        max_per_split_lsh=args.max_per_split_lsh,
        seed=args.seed,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

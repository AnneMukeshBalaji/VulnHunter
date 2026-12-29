"""Export CVEfixes vulnerable C/C++ methods into the shared CSV schema."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

from src.devign_prepare import SHARED_COLUMNS, normalize_function

QUERY = """
SELECT
  cv.cve_id AS cve_id,
  cv.cvss3_base_score AS cvss3_score,
  cv.cvss3_base_severity AS cvss3_severity,
  cv.cvss2_base_score AS cvss2_score,
  cv.severity AS source_severity,
  GROUP_CONCAT(DISTINCT cc.cwe_id) AS cwe_ids,
  fx.hash AS commit_hash,
  COALESCE(r.repo_name, fx.repo_url, '') AS source_project,
  f.programming_language AS programming_language,
  f.filename AS filename,
  f.diff AS diff,
  m.method_change_id AS method_change_id,
  m.name AS method_name,
  m.signature AS method_signature,
  m.start_line AS start_line,
  m.end_line AS end_line,
  m.code AS method_code
FROM method_change AS m
JOIN file_change AS f ON f.file_change_id = m.file_change_id
JOIN fixes AS fx ON fx.hash = f.hash
JOIN cve AS cv ON cv.cve_id = fx.cve_id
LEFT JOIN repository AS r ON r.repo_url = fx.repo_url
LEFT JOIN cwe_classification AS cc ON cc.cve_id = cv.cve_id
WHERE UPPER(f.programming_language) IN ('C', 'C++', 'CPP', 'CXX')
  AND LOWER(CAST(m.before_change AS TEXT)) IN ('true', '1')
GROUP BY m.method_change_id, cv.cve_id, fx.hash, r.repo_name, fx.repo_url,
         f.programming_language, f.filename, f.diff, m.name, m.signature,
         m.start_line, m.end_line, m.code
ORDER BY cv.cve_id, fx.hash, f.filename, m.start_line
"""


def _severity(cvss3_severity: Any, source_severity: Any) -> str:
    value = str(cvss3_severity or "").strip()
    if value.lower() in {"none", "low", "medium", "high", "critical"}:
        return value.title() if value.lower() != "none" else "None"
    # CVEfixes' generic severity field can contain a numeric score; don't
    # convert it into a category without a confirmed CVSS version.
    value = str(source_severity or "").strip()
    if value.lower() in {"none", "low", "medium", "high", "critical"}:
        return value.title() if value.lower() != "none" else "None"
    return ""


def export_cvefixes(database_path: str | Path, output_path: str | Path,
                    report_path: str | Path) -> dict[str, Any]:
    """Stream vulnerable C/C++ method rows and report missing label coverage."""
    database_path, output_path, report_path = map(Path, (database_path, output_path, report_path))
    if not database_path.is_file():
        raise FileNotFoundError(database_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    language_counts: Counter[str] = Counter()
    missing_cwe = missing_score = 0
    output_rows = 0
    with sqlite3.connect(f"file:{database_path.resolve()}?mode=ro", uri=True) as connection:
        connection.row_factory = sqlite3.Row
        available_tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        required = {"cve", "fixes", "file_change", "method_change", "cwe_classification", "repository"}
        absent = sorted(required - available_tables)
        if absent:
            raise ValueError(f"CVEfixes database is missing required tables: {', '.join(absent)}")
        total_methods = connection.execute("SELECT COUNT(*) FROM method_change").fetchone()[0]
        cursor = connection.execute(QUERY)
        with output_path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=SHARED_COLUMNS)
            writer.writeheader()
            for row in cursor:
                code = str(row["method_code"] or "").strip()
                if not code:
                    continue
                raw_cwes = str(row["cwe_ids"] or "")
                cwe_ids = sorted({item.strip() for item in raw_cwes.split(",") if item.strip()})
                cwe = ";".join(cwe_ids)
                cvss3 = row["cvss3_score"]
                cvss2 = row["cvss2_score"]
                score = cvss3 if cvss3 not in (None, "") else cvss2
                severity = _severity(row["cvss3_severity"], row["source_severity"])
                fp = hashlib.sha256(normalize_function(code).encode("utf-8")).hexdigest()
                identity = "\0".join((
                    str(row["cve_id"] or ""), str(row["commit_hash"] or ""),
                    str(row["filename"] or ""), str(row["start_line"] or ""),
                    str(row["method_name"] or ""), str(row["method_signature"] or ""),
                    str(row["method_change_id"] or ""), fp,
                ))
                sample_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
                writer.writerow({
                    "sample_id": f"cvefixes-{sample_id}", "source": "CVEfixes",
                    "source_project": row["source_project"] or "",
                    "source_commit_id": row["commit_hash"] or "", "cve_id": row["cve_id"] or "",
                    "function_code": code, "vulnerable": 1, "vulnerable_lines": "",
                    "cwe_id": cwe, "severity": severity,
                    "cvss_score": "" if score is None else str(score), "fix_diff": row["diff"] or "",
                    "line_label_method": "",
                })
                output_rows += 1
                language_counts[str(row["programming_language"] or "unknown")] += 1
                missing_cwe += not bool(cwe)
                missing_score += score in (None, "")
    report = {
        "database": str(database_path), "total_method_change_rows": total_methods,
        "language_filter": ["C", "C++", "CPP", "CXX"], "before_change_filter": ["True", "1"],
        "exported_rows": output_rows, "language_counts": dict(language_counts),
        "missing_cwe_rows": missing_cwe, "missing_cvss_score_rows": missing_score,
        "line_label_note": "CVEfixes method code marks pre-fix vulnerable methods; this export does not infer exact vulnerable lines.",
        "severity_note": "Use CVSS v3 source severity when present; retain missing categories rather than mapping unversioned numeric scores.",
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("--output", type=Path, default=Path("data/processed/cvefixes_c_cpp.csv"))
    parser.add_argument("--report", type=Path, default=Path("reports/cvefixes_cleaning_report.json"))
    args = parser.parse_args()
    print(json.dumps(export_cvefixes(args.database, args.output, args.report), indent=2))


if __name__ == "__main__":
    main()

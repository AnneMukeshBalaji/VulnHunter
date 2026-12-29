import csv
import sqlite3
import tempfile
import unittest
from pathlib import Path

from src.devign_prepare import SHARED_COLUMNS
from src.cvefixes_export import export_cvefixes


class CvefixesExportTests(unittest.TestCase):
    def test_exports_vulnerable_c_and_cpp_methods_with_cve_cwe_cvss_and_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "fixture.db"
            with sqlite3.connect(db) as conn:
                conn.executescript("""
                    CREATE TABLE cve(cve_id TEXT, severity TEXT, cvss3_base_score REAL, cvss3_base_severity TEXT, cvss2_base_score REAL);
                    CREATE TABLE fixes(cve_id TEXT, hash TEXT, repo_url TEXT);
                    CREATE TABLE commits(hash TEXT, repo_url TEXT);
                    CREATE TABLE repository(repo_url TEXT, repo_name TEXT, repo_language TEXT);
                    CREATE TABLE file_change(file_change_id INTEGER, hash TEXT, filename TEXT, programming_language TEXT, diff TEXT, code_before TEXT, code_after TEXT);
                    CREATE TABLE method_change(method_change_id INTEGER, file_change_id INTEGER, name TEXT, signature TEXT, start_line INTEGER, end_line INTEGER, code TEXT, before_change TEXT);
                    CREATE TABLE cwe_classification(cve_id TEXT, cwe_id TEXT);
                """)
                conn.executemany("INSERT INTO cve VALUES(?,?,?,?,?)", [
                    ("CVE-1", "High", 8.1, "High", 7.5), ("CVE-2", "", None, "", None)])
                conn.executemany("INSERT INTO fixes VALUES(?,?,?)", [
                    ("CVE-1", "abc123", "https://github.com/org/repo"),
                    ("CVE-2", "def456", "https://github.com/org/repo")])
                conn.executemany("INSERT INTO commits VALUES(?,?)", [
                    ("abc123", "https://github.com/org/repo"), ("def456", "https://github.com/org/repo")])
                conn.execute("INSERT INTO repository VALUES(?,?,?)", ("https://github.com/org/repo", "org/repo", "C"))
                conn.executemany("INSERT INTO file_change VALUES(?,?,?,?,?,?,?)", [
                    (1, "abc123", "a.c", "C", "diff-a", "old-a", "new-a"),
                    (2, "abc123", "b.cpp", "C++", "diff-b", "old-b", "new-b"),
                    (3, "def456", "c.java", "Java", "diff-c", "old-c", "new-c"),
                    (4, "def456", "d.c", "C", "diff-d", "old-d", "new-d")])
                conn.executemany("INSERT INTO method_change VALUES(?,?,?,?,?,?,?,?)", [
                    (11, 1, "a", "a()", 1, 3, "int a(){return 0;}", "True"),
                    (12, 2, "b", "b()", 1, 3, "int b(){return 0;}", "True"),
                    (13, 3, "c", "c()", 1, 3, "int c(){return 0;}", "True"),
                    (14, 1, "a", "a()", 1, 3, "int a(){return 1;}", "False"),
                    (15, 4, "a", "a()", 1, 3, "int a(){return 0;}", "True")])
                conn.executemany("INSERT INTO cwe_classification VALUES(?,?)", [
                    ("CVE-1", "CWE-119"), ("CVE-1", "CWE-79")])

            output, report = root / "out.csv", root / "report.json"
            stats = export_cvefixes(db, output, report)
            with output.open(encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream)
                rows = list(reader)
                self.assertEqual(reader.fieldnames, SHARED_COLUMNS)

        self.assertEqual(len(rows), 3)
        self.assertEqual({row["source_commit_id"] for row in rows}, {"abc123", "def456"})
        self.assertEqual(len({row["sample_id"] for row in rows}), 3)
        self.assertEqual(rows[0]["cwe_id"], "CWE-119;CWE-79")
        self.assertEqual(rows[0]["cvss_score"], "8.1")
        self.assertEqual(rows[0]["severity"], "High")
        self.assertEqual(stats["exported_rows"], 3)
        self.assertEqual(stats["language_counts"], {"C": 2, "C++": 1})


if __name__ == "__main__":
    unittest.main()

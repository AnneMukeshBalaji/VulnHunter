import csv
import tempfile
import unittest
from pathlib import Path

from src.near_dup_check import abstract_tokens, audit_splits


class NearDupCheckTests(unittest.TestCase):
    def test_abstract_tokens_catches_renamed_identifiers(self):
        a = "int foo(char *buf, int len) { if (len > 10) return buf[0]; return 0; }"
        b = "int bar(char *dst, int size) { if (size > 99) return dst[1]; return 2; }"
        self.assertEqual(abstract_tokens(a), abstract_tokens(b))

    def test_audit_splits_reports_exact_zero_and_abstract_overlap(self):
        code_a = "int alpha(char *src, int n) { int i; for (i = 0; i < n; i++) { src[i] = 0; } return n; }"
        code_b = "int beta(char *out, int m) { int j; for (j = 0; j < m; j++) { out[j] = 1; } return m; }"
        code_c = "void unrelated() { return; }"
        cols = ["sample_id", "function_code", "source_project", "source_commit_id", "cve_id"]
        with tempfile.TemporaryDirectory() as tmp:
            t, v, s = Path(tmp) / "train.csv", Path(tmp) / "val.csv", Path(tmp) / "test.csv"
            for path, rows in [
                (t, [{"sample_id": "t1", "function_code": code_a, "source_project": "p1", "source_commit_id": "c1", "cve_id": "CVE-1"}]),
                (v, [{"sample_id": "v1", "function_code": code_b, "source_project": "p1", "source_commit_id": "c1", "cve_id": "CVE-1"}]),
                (s, [{"sample_id": "s1", "function_code": code_c, "source_project": "p2", "source_commit_id": "c2", "cve_id": "CVE-2"}]),
            ]:
                with path.open("w", encoding="utf-8", newline="") as f:
                    w = csv.DictWriter(f, fieldnames=cols)
                    w.writeheader()
                    w.writerows(rows)
            res = audit_splits({"train": t, "validation": v, "test": s}, min_tokens=10, num_perm=16, bands=4)
            self.assertEqual(res["exact_normalized_overlap"]["train_validation"], 0)
            self.assertEqual(res["identifier_abstracted_hash_overlap"]["train_validation"], 1)
            self.assertEqual(res["unique_commit_overlap"]["train_validation"], 1)
            self.assertEqual(res["unique_commit_overlap"]["train_test"], 0)
            self.assertEqual(res["minhash_lsh_near_duplicates"]["train_validation"]["near_duplicate_count"], 1)


if __name__ == "__main__":
    unittest.main()

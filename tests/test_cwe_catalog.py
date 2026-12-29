import unittest

from src.cwe_catalog import CWE_CLASSES, SEVERITY_CLASSES, describe_cwe


class CweCatalogTests(unittest.TestCase):
    def test_catalog_covers_all_16_classes_with_defensive_fields(self):
        self.assertEqual(len(CWE_CLASSES), 16)
        self.assertEqual(SEVERITY_CLASSES, ("Low", "Medium", "High", "Critical"))
        for cwe in CWE_CLASSES:
            info = describe_cwe(cwe)
            self.assertEqual(info["cwe_id"], cwe)
            self.assertTrue(info["cwe_name"])
            self.assertTrue(info["summary"])
            self.assertTrue(info["fix_direction"])

    def test_unknown_cwe_maps_to_other(self):
        self.assertEqual(describe_cwe("CWE-99999")["cwe_id"], "Other")


if __name__ == "__main__":
    unittest.main()

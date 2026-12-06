import unittest

from src.line_mapping import map_offsets_to_lines
from src.explain import attention_to_line_scores


class LineMappingExplanationTests(unittest.TestCase):
    def test_maps_offsets_to_one_based_lines_and_targets(self):
        code = "int a;\nreturn a;\n"
        offsets = [(0, 0), (0, 3), (4, 5), (5, 6), (6, 7), (7, 13), (14, 15), (15, 16), (0, 0)]
        result = map_offsets_to_lines(code, offsets, [2])
        self.assertEqual(result["token_lines"], [0, 1, 1, 1, 1, 2, 2, 2, 0])
        self.assertEqual(result["line_labels"], [0, 0, 0, 0, 0, 1, 1, 1, 0])

    def test_aggregates_cls_attention_over_tokens_to_source_lines(self):
        attentions = [[[
            [0.0, 0.2, 0.3, 0.5],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ], [
            [0.0, 0.4, 0.2, 0.4],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ]]]
        scores = attention_to_line_scores(attentions, [0, 1, 1, 2])
        self.assertAlmostEqual(scores[1], 0.55)
        self.assertAlmostEqual(scores[2], 0.45)


if __name__ == "__main__":
    unittest.main()

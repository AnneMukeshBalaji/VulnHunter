import unittest

from src.chunking import aggregate_chunk_scores, chunk_function


class FakeTokenizer:
    cls_token_id = 0
    sep_token_id = 2

    def encode(self, code, add_special_tokens=False):
        return [int(item) for item in code.split()] if code.strip() else []


class ChunkingTests(unittest.TestCase):
    def setUp(self):
        self.tokenizer = FakeTokenizer()

    def test_short_input_returns_one_special_token_wrapped_chunk(self):
        chunks = chunk_function("1 2 3", self.tokenizer, max_len=6, stride=2)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0]["input_ids"], [0, 1, 2, 3, 2])
        self.assertEqual((chunks[0]["start"], chunks[0]["end"]), (0, 3))

    def test_exact_body_limit_returns_one_chunk(self):
        chunks = chunk_function(" ".join(map(str, range(4))), self.tokenizer, max_len=6, stride=2)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(len(chunks[0]["input_ids"]), 6)

    def test_long_input_has_configured_overlap_and_respects_limit(self):
        chunks = chunk_function(" ".join(map(str, range(10))), self.tokenizer, max_len=6, stride=2)
        self.assertTrue(all(len(chunk["input_ids"]) <= 6 for chunk in chunks))
        self.assertEqual(chunks[0]["end"] - chunks[1]["start"], 2)
        self.assertEqual(chunks[-1]["end"], 10)

    def test_invalid_stride_is_rejected(self):
        with self.assertRaises(ValueError):
            chunk_function("1 2", self.tokenizer, max_len=6, stride=4)
        with self.assertRaises(ValueError):
            chunk_function("1 2", self.tokenizer, max_len=6, stride=-1)
        with self.assertRaises(ValueError):
            chunk_function("1", self.tokenizer, max_len=2, stride=0)

    def test_chunk_scores_use_max_aggregation(self):
        self.assertEqual(aggregate_chunk_scores([0.1, 0.8, 0.3]), 0.8)


if __name__ == "__main__":
    unittest.main()

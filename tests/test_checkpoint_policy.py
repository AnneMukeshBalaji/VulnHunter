import ast
import unittest
from pathlib import Path


class CheckpointPolicyTest(unittest.TestCase):
    def test_torch_load_requires_explicit_weights_only_true(self):
        src = Path(__file__).resolve().parents[1] / "src"
        for name in ("evaluate.py", "train_unified.py"):
            tree = ast.parse((src / name).read_text(encoding="utf-8"))
            for call in ast.walk(tree):
                if not isinstance(call, ast.Call) or ast.unparse(call.func) != "torch.load":
                    continue
                with self.subTest(file=name, line=call.lineno):
                    options = {kw.arg: kw.value for kw in call.keywords}
                    flag = options.get("weights_only")
                    self.assertTrue(
                        isinstance(flag, ast.Constant) and flag.value is True,
                        "torch.load must specify weights_only=True",
                    )

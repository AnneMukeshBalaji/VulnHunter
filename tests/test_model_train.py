import unittest
from types import SimpleNamespace

import torch
from torch import nn

from src.model import VulnHunterModel
from src.train import multitask_loss, train_epoch


class DummyEncoder(nn.Module):
    def __init__(self, hidden_size=8):
        super().__init__()
        self.config = SimpleNamespace(hidden_size=hidden_size)
        self.embedding = nn.Embedding(32, hidden_size)

    def forward(self, input_ids, attention_mask=None, output_attentions=False, return_dict=True):
        hidden = self.embedding(input_ids)
        return SimpleNamespace(last_hidden_state=hidden, attentions=None)


class ModelTrainTests(unittest.TestCase):
    def test_shared_encoder_returns_detection_localization_cwe_and_severity_logits(self):
        model = VulnHunterModel(DummyEncoder(), num_cwe=16, num_severity=4)
        result = model(torch.ones((3, 7), dtype=torch.long), torch.ones((3, 7), dtype=torch.long))
        self.assertEqual(result["detection_logits"].shape, (3,))
        self.assertEqual(result["line_logits"].shape, (3, 7))
        self.assertEqual(result["cwe_logits"].shape, (3, 16))
        self.assertEqual(result["severity_logits"].shape, (3, 4))

    def test_joint_loss_masks_unlabeled_tasks(self):
        outputs = {
            "detection_logits": torch.zeros(2, requires_grad=True),
            "line_logits": torch.zeros((2, 3), requires_grad=True),
            "cwe_logits": torch.zeros((2, 4), requires_grad=True),
            "severity_logits": torch.zeros((2, 4), requires_grad=True),
        }
        batch = {
            "vulnerable": torch.tensor([0.0, 1.0]),
            "line_labels": torch.zeros((2, 3)),
            "line_mask": torch.zeros((2, 3)),
            "cwe_targets": torch.zeros((2, 4)),
            "cwe_mask": torch.zeros(2),
            "severity_targets": torch.tensor([-100, -100]),
        }
        total, parts = multitask_loss(outputs, batch)
        self.assertTrue(torch.isfinite(total))
        self.assertGreater(parts["detection"].item(), 0)
        self.assertEqual(parts["line"].item(), 0)
        self.assertEqual(parts["cwe"].item(), 0)
        self.assertEqual(parts["severity"].item(), 0)
        total.backward()
    def test_train_epoch_updates_the_shared_model(self):
        model = VulnHunterModel(DummyEncoder(), num_cwe=4, num_severity=4)
        optimizer = torch.optim.AdamW(model.parameters(), lr=0.01)
        before = model.detection_head.weight.detach().clone()
        batch = {
            "input_ids": torch.tensor([[1, 2, 3], [4, 5, 6]]),
            "attention_mask": torch.ones((2, 3), dtype=torch.long),
            "vulnerable": torch.tensor([0.0, 1.0]),
            "line_labels": torch.zeros((2, 3)),
            "line_mask": torch.zeros((2, 3)),
            "cwe_targets": torch.zeros((2, 4)),
            "cwe_mask": torch.zeros(2),
            "severity_targets": torch.tensor([-100, -100]),
        }
        metrics = train_epoch(model, [batch], optimizer, device="cpu")
        self.assertTrue(torch.isfinite(torch.tensor(metrics["total"])))
        self.assertFalse(torch.equal(before, model.detection_head.weight.detach()))


if __name__ == "__main__":
    unittest.main()

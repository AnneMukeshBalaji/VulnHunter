"""Demonstrate real CodeBERT attention mapped back to source lines."""
import torch
from transformers import AutoModel, AutoTokenizer

from src.explain import attention_to_line_scores
from src.line_mapping import tokenize_with_line_labels

MODEL = "microsoft/codebert-base"
CODE = """int checked_read(char *buffer, size_t capacity) {
    if (buffer == NULL || capacity == 0) return -1;
    return (int)fread(buffer, 1, capacity, stdin);
}
"""


def main() -> None:
    tokenizer = AutoTokenizer.from_pretrained(MODEL, use_fast=True)
    encoded = tokenizer(CODE, return_tensors="pt", return_offsets_mapping=True)
    offsets = encoded.pop("offset_mapping")[0].tolist()
    mapping = tokenize_with_line_labels(CODE, tokenizer, vulnerable_lines=[2])
    model = AutoModel.from_pretrained(MODEL, attn_implementation="eager").eval()
    with torch.no_grad():
        output = model(input_ids=encoded["input_ids"], attention_mask=encoded["attention_mask"], output_attentions=True)
    if not output.attentions:
        raise RuntimeError("model did not return attention tensors")
    scores = attention_to_line_scores(output.attentions, mapping["token_lines"], attention_mask=encoded["attention_mask"][0].tolist())
    print({"token_count": len(offsets), "illustrative_target_line": 2,
           "line_attention_scores": scores,
           "note": "Attention visualization only; the target line is illustrative, not a model prediction."})


if __name__ == "__main__":
    main()

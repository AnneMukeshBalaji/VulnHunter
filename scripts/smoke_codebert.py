"""Run a real tokenizer and encoder forward pass for the selected CodeBERT checkpoint."""
import argparse

import torch
from transformers import AutoModel, AutoTokenizer


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="microsoft/codebert-base")
    parser.add_argument("--code", default="int add(int a, int b) { return a + b; }")
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModel.from_pretrained(args.model).to(device).eval()
    batch = tokenizer(args.code, return_tensors="pt", truncation=True, max_length=512).to(device)
    with torch.no_grad():
        output = model(**batch)
    print({
        "model": args.model,
        "device": str(device),
        "cuda_available": torch.cuda.is_available(),
        "token_count_including_specials": int(batch["attention_mask"].sum().item()),
        "input_shape": list(batch["input_ids"].shape),
        "last_hidden_state_shape": list(output.last_hidden_state.shape),
    })


if __name__ == "__main__":
    main()

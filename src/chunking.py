def chunk_function(code, tokenizer, max_len=512, stride=128):
    """Split code into overlapping chunks that each fit CodeBERT's limit.

    max_len: total tokens per chunk, including <s> and </s>
    stride:  number of tokens shared between neighbouring chunks
    Returns a list of dicts: input_ids, start, end (token positions in the full function).
    """
    body_len = max_len - 2                      # room for <s> and </s>
    if stride >= body_len:
        raise ValueError("stride must be smaller than max_len - 2")

    ids = tokenizer.encode(code, add_special_tokens=False)
    step = body_len - stride
    chunks, start = [], 0

    while True:
        end = min(start + body_len, len(ids))
        piece = ids[start:end]
        chunks.append({
            "input_ids": [tokenizer.cls_token_id] + piece + [tokenizer.sep_token_id],
            "start": start,
            "end": end,
        })
        if end == len(ids):
            break
        start += step

    return chunks

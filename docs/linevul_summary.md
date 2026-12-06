# LineVul summary

LineVul fine-tunes CodeBERT for function-level vulnerability prediction and uses attention scores to rank suspicious source lines. The submitted VulnHunter proposal uses this as a baseline and identifies a planned extension: a trained localization head, CWE and severity classification, and scanning of live GitHub repositories.[4]

## Relevance to VulnHunter
- Use its CodeBERT and attention-based line-ranking approach as a comparison point.
- Do not describe LineVul as having no line ranking; its attention ranking is part of the method.
- Distinguish an attention-derived ranking from VulnHunter's planned supervised line-localization head.
- Evaluate detection and line localization separately; attention visualization alone is not evidence of accurate localization.

## Scope note
This is a short proposal-aligned summary, not a reproduction or independent replication of LineVul's experiments. The submitted deck's references identify the paper as Fu and Tantithamthavorn, MSR 2022.

## Sources

[4] https://research.monash.edu/en/publications/linevul-a-transformer-based-line-level-vulnerability-prediction — LineVul MSR 2022 paper

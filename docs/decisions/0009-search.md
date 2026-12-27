# 9. Search the sentences, then follow the link

**Problem.** A question such as "someone copied our files to the cloud" shares few words with the text
of the right technique. Ordinary vector search on those texts finds it in the top five about half the time.

**Decision**
- Sentences from reports are stored **on the links of the graph**: "group G *uses* technique T, seen as
  follows". A search finds the sentence, and its link leads to the technique.
- Four searches run and are joined by rank: items and sentences, each by keyword and by meaning.
- 56 CISA advisories add 1,143 such links. CISA tags techniques inside its sentences, so code reads
  them. No model extracts anything, so there is nothing to hallucinate.
- The model is `snowflake-arctic-embed-xs`: 23 MB, on the CPU, Apache 2.0.

```mermaid
flowchart LR
  Q[Question] --> KI[Items by keyword] & VI[Items by meaning] & KS[Sentences by keyword] & VS[Sentences by meaning]
  KS & VS -->|follow the link| T[Technique, tool or weakness]
  KI & VI --> F[Join by rank]
  T --> F --> R[Results with their sentence and page]
```

**Measured** with `evals/search.py`, see [evaluation](../evaluation.md):

| Model, all four searches | Size | ATT&CK | CISA |
|---|---|---|---|
| **arctic-embed-xs** | 23 MB | 0.738 | 0.528 |
| bge-small | 34 MB | 0.758 | 0.521 |
| gte-small | 34 MB | 0.747 | 0.519 |

The differences are smaller than the uncertainty, so the smallest one was taken.

**Rejected**
- *Personalized PageRank from the best results.* It fell from 0.738 to 0.573 and from 0.528 to 0.446,
  because it pulls towards techniques that everybody uses.
- *Adding tactic and parent names to the text before embedding.* No gain.
- *Extracting links from advisories with a model.* The tags of CISA's own experts are better and free.
- *ATTACK-BERT and SecureBERT 2.0.* Trained on security text, but only published for PyTorch, which
  would add hundreds of megabytes. Not tested.
- *A second model that reorders the results.* Too slow on a CPU for a live investigation. Not tested.

# 8. Fixed repairs, and questions with proof

**Problem.** The first report on the web lab found the attack but gave poor advice. A model chose from
long texts, so a hacked web shop was told to reset Windows domain accounts, and nobody told it to use
query parameters.

**Decision**
- **Repairs are written by hand** for the ten weaknesses our own rules can find: steps, code before and
  after, a way to check, and one quoted sentence with its page. Code picks them, not a model. A test
  fails when a rule names a weakness that has no repair.
- **Questions follow the rules of the report** (general knowledge since changed, see [decision 11](0011-general-knowledge.md))**.** Every sentence names its proof, code checks it, and a
  second model reads each sentence about the log next to that proof. What fails is left out.
- **A web log never gets more than "probably".** It shows requests and answers, not what happened inside.
- **Real names come back for the reader only.** Models see `HOST-1`; the page shows the real name.

```mermaid
flowchart LR
  Q[Question] --> R[Replace names] --> M{{Model}}
  G[(Graph)] --> M
  C[Clues, report, repairs] --> M
  M -->|fact missing| W[Look up once] --> M
  M --> P[Check proof] --> S{{Second model}} --> A[Answer with proof]
```

**Free limits, measured in December 2026.** `gemini-3.6-flash` allows 20 requests a day, and the three
Groq models 100 a day each. Limits count per model, so several readers are configured. A model that is
out of quota or too slow is asked last or skipped. Answers took 3 to 13 seconds after this change, and
up to 73 before.

**Rejected**
- *Let the model write the repair.* It reads well and is sometimes wrong, which is worse than nothing.
- *Free chat without proof.* It would answer more, and nobody could tell which part is true.

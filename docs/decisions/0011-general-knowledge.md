# 11. General knowledge may be shown without a source

**Problem.** Every sentence of an answer needed a stored source, also for questions such as "What is Cobalt Strike?". Correct answers were deleted because no page said it in the same way. On 20 unseen questions the app was right in 40%, the same model alone in 80%. A tool that answers worse than the model inside it is not worth using.

**Decision.** Two kinds of sentences, two rules (`investigate/questions.py`):

| | About this case | General knowledge |
|---|---|---|
| Example | "They read the customer orders" | "Double extortion means the data is also stolen" |
| Needs | A line of the log or an action of the report | Nothing |
| Second model checks | That the proof shows it | That it is correct, and not about this case |
| Without proof | Never shown | Shown, marked "without a source here" |

**Answer first, search after.** For a general question the model does not see the log or our pages before it answers. When it did, it repeated whatever had been found, also when that did not fit. A source is added afterwards, when the second model confirms that one of the pages says the same.

**What stays.** The report itself, everything about the case, no links or commands written by a model, and nobody is named as the culprit.

**The price.** A general sentence can be wrong when both models are wrong. The mark tells the reader which sentences those could be.

This replaces the part of [decision 8](0008-repairs-and-questions.md) that asked for a source under every answer.

Results: [evaluation](../evaluation.md#answering-questions).

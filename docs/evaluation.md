# Evaluation

Measured results, including weak ones. More are added as parts are finished.

## Finding the attack in the log

**Data:** the APT29 day 1 recording from [Security-Datasets](https://github.com/OTRF/Security-Datasets), a lab recreation: 196,081 events from 4 computers in 33 minutes. **Answers:** the steps in the [published plan](https://github.com/center-for-threat-informed-defense/adversary_emulation_library/tree/master/apt29) for the same attack.

| Rules only | Result |
|---|---|
| Events flagged | 1,843 of 196,081 (0.9%) |
| Planned techniques found | **12 of 29** (sub-techniques counted under their parent) |
| Planned steps whose technique was found | 26 of 58 |

**Why it misses.** Most missed techniques are quiet ones: listing files, processes, users or network settings. Administrators do the same every day, so rules rightly stay silent.

**What follows from it.** Lowering the bar would flood the user with false alarms. Instead, `detect/processes.py` follows which program started which. Starting from the disguised file, it links 34 programs into one family, including hidden shells, the administrator bypass, file wiping and PsExec. A second family on another computer holds the archive step. Microsoft's own Azure agent, wrongly flagged by a rule, falls into a separate family.

**Not measured yet:** how many more planned steps the families recover.

**Read these numbers with care:**
- This is one recording. Our own rule for the disguised file was written after looking at it, so day 2 and other recordings are needed for a fair test.
- The published plan's technique labels are sometimes approximate, and it does not label everything. Techniques flagged beyond the plan are therefore not all false alarms: PsExec and the password-protected archive are real.

## Matching evidence to known groups

On 203 held-out test reports, the right group is first 32.5% of the time and in the top five 53.7%, against about 3% by chance. See [decision 3](decisions/0003-group-ranking.md).

## Finding the right knowledge

The question: given a sentence about what an intruder did, which search finds the right technique among
706? Two tests: 1,000 sentences that ATT&CK wrote about groups, and 638 sentences from CISA advisories,
which other people wrote and tagged. Names were removed, and no search could use a passage about the
same actor or from the same report. The method was chosen on separate tuning sentences.

| Search | ATT&CK, nDCG@10 | right in the top 5 | CISA, nDCG@10 | right in the top 5 |
|---|---|---|---|---|
| Keywords on technique texts | 0.485 | 56.5% | 0.352 | 42.6% |
| Vectors on technique texts (ordinary RAG) | 0.494 | 56.1% | 0.380 | 44.7% |
| Both of these | 0.544 | 62.2% | 0.430 | 50.3% |
| Vectors on report sentences, then follow the link | 0.728 | 82.4% | 0.471 | 56.4% |
| **All four together (used in the app)** | **0.738** | **84.1%** | **0.528** | **62.4%** |

The 95% intervals of the last row are 0.713 to 0.766 and 0.461 to 0.610. For ordinary RAG they are
0.459 to 0.530 and 0.304 to 0.490. The full table comes from `evals/search.py`, the reasons are in
[decision 9](decisions/0009-search.md).

**Read these numbers with care**
- Real reports are clearly harder: for CISA's sentences the right technique is missing from the top
  five more than a third of the time. The investigator therefore reads several results.
- Searching report sentences by keywords alone gets 0.750 on the first test. Vectors help mostly on
  text by other authors.

## Suggesting what to check next

Half of each report's steps are hidden, along with its whole group. Ten suggestions recover 30.9% of what they could, against 26.2% for simply naming the most common techniques (gain 3.1 to 6.3 points, 95% interval, 183 test reports). See [decision 4](decisions/0004-next-steps.md).

## Resemblance on a real log

**It did not find the intended group.** On the APT29 recording, APT29 ranks between 62nd and 85th, depending on which clues are used. Matching works far better on techniques listed in written reports than on techniques raised by detection rules. The app therefore names a group only when it clearly leads, which it does not here: see [decision 5](decisions/0005-when-to-name-a-group.md).

## The web lab

[The lab](../lab/README.md) is a shop with five known weaknesses. The log holds 1,542 lines from normal
visitors and one intruder. The true story is in [answers.md](../lab/answers.md).

| | At first | Now |
|---|---|---|
| Steps found, of 7 | 6 | 7 |
| Clues that pointed at a normal visitor | 1 | 0 |
| Same attack counted twice (proxy and app log) | 6 | 0 |
| Named a culprit | no | no |

- The missed step was reading other customers' orders. It had been left without a rule on purpose.
  Its rule came later, so "7 of 7" is a regression test, **not** a measure of unseen attacks.
- The clue against a normal visitor came from ten mistyped passwords from one address. The rule did
  not change; the visitors of the lab now make fewer mistakes. A busy office behind one address
  could still cause this clue, which counts as weak.
- With the repairs switched on, all five weaknesses were closed and every attack on them failed.
  The shop and its repairs were written by the same author as the app.

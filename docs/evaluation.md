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

## Suggesting what to check next

Half of each report's steps are hidden, along with its whole group. Ten suggestions recover 30.9% of what they could, against 26.2% for simply naming the most common techniques (gain 3.1 to 6.3 points, 95% interval, 183 test reports). See [decision 4](decisions/0004-next-steps.md).

## Resemblance on a real log

**It did not find the intended group.** On the APT29 recording, APT29 ranks between 62nd and 85th, depending on which clues are used. Matching works far better on techniques listed in written reports than on techniques raised by detection rules. The app therefore names a group only when it clearly leads, which it does not here: see [decision 5](decisions/0005-when-to-name-a-group.md).

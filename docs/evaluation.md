# Evaluation

Measured results, including weak ones.

**To measure again:** `make eval` needs no key, download or database, and covers matching groups and suggesting steps. The other scripts in `evals/` say at the top which public files they need.

## Finding the attack in the log

**Data:** two recordings of a staged APT29 attack from [Security-Datasets](https://github.com/OTRF/Security-Datasets). **Answers:** the steps in the [published plan](https://github.com/center-for-threat-informed-defense/adversary_emulation_library/tree/master/apt29). Rules were written while looking at day 1. **Day 2 was only opened for this test.**

| Rules only, `evals/recording.py` | Day 1 | Day 2 (unseen) |
|---|---|---|
| Events | 196,081 | 587,286 |
| Events flagged | 1,845 (0.9%) | 3,266 (0.6%) |
| Planned techniques found | **12 of 29** | **6 of 16** |
| Planned steps whose technique was found | 26 of 58 | 8 of 21 |

So the rules do about as well on a recording they were not written for: they find around four in ten techniques.

**Why it misses.** Most missed techniques are quiet ones: listing files, processes, users or network settings. Administrators do the same every day, so rules rightly stay silent.

**What follows from it.** Lowering the bar would flood the user with false alarms. Instead, `detect/processes.py` follows which program started which. Starting from the disguised file, it links 34 programs into one family, including hidden shells, the administrator bypass, file wiping and PsExec. A second family on another computer holds the archive step. Microsoft's own Azure agent, wrongly flagged by a rule, falls into a separate family.

**Not measured yet:** how many more planned steps the families recover.

**Read these numbers with care:**
- Both recordings come from the same staged attack. Other intruders may leave more or fewer traces.
- Day 2 is larger than the 1 GB the app accepts, so this test raised that limit.
- The published plan's technique labels are sometimes approximate, and it does not label everything. Techniques flagged beyond the plan are therefore not all false alarms: PsExec and the password-protected archive are real.

## Not crying wolf

**Data:** two healthy Windows computers from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), recorded while software was installed and used, and nine short recordings of single attack methods.

| Recording | Events | Clues | Most different strong alerts within an hour | The app says |
|---|---|---|---|---|
| Healthy Windows 7 | 129,556 | 10 | 2 | This log cannot tell |
| Healthy Windows Server 2022 | 240,768 | 1 | 1 | This log cannot tell |
| Four methods with several traces | 10 to 18 | 5 to 10 | 3 to 7 | investigates |
| Password guessing, then a sign-in | 12 | 3 | our own rule | investigates |
| Four methods that leave one trace or none | 4 to 112 | 0 to 3 | 0 to 1 | cannot tell, or no sign |
| APT29 day 1 | 196,081 | 76 | 16 | investigates |

A single alert is common on healthy computers, because installers and updates do unusual things. So alerts count as a break-in only when three different strong ones fall within an hour, or when a rule that already looks at many lines speaks up.

- **The price:** a real intruder who triggers only one alert gets "This log cannot tell", with the question who caused it. The app never says "you are safe".
- The limit of three was chosen on these same recordings, so it still needs a test on others.

**Real servers.** These public logs were tried last, with every rule finished. They showed two faults, now fixed, so they are no longer unseen.

| Log | Lines | The app says |
|---|---|---|
| Two real web servers ([Elastic examples](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats)) | 61,462 | No sign, and no clue |
| An SSH server under attack ([Loghub](https://github.com/logpai/loghub)) | 2,000 | Six addresses guessed passwords, no sign it worked |
| An old Linux server under attack (Loghub) | 2,000 | 27 addresses guessed passwords, no sign it worked. At first it could not read these lines |
| Apache error log and Windows update log (Loghub) | 4,000 | I cannot read this. Please send the access log |

- The ordinary visitors of the web lab, more than 500 requests, raise no clue at all.

## Do the sentences hold?

Every "what happened" sentence of the two recorded cases was read by hand next to its log lines.

| | First recording | After the fix |
|---|---|---|
| Web shop | 7 of 7 | 7 of 7 |
| APT29 day 1 | 4 of 7 | 7 of 7 |

- The three that failed: a Windows Defender setting blamed on the intruder, "read passwords" where
  the log shows a try, and files called "sensitive". The second model had let all three pass.
  Code now refuses such sentences.
- "They bypassed User Account Control" rests on the known meaning of the registry change.
- This is a small check by the author on the cases that the fix was made with. It shows that the
  known faults are gone, not how often others occur in new cases.

## Matching evidence to known groups

On 202 held-out test reports, the right group is first 32.7% of the time and in the top five 54.0%, against about 3% by chance. See [decision 3](decisions/0003-group-ranking.md).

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

## Against a model that gets the raw log

`evals/raw_log.py` gives a model the whole log of the web lab (1,542 lines), without any of our rules.
Three tries with `gemini-3.5-flash-lite`, counted by line number:

| | Attack steps found | Lines blamed wrongly |
|---|---|---|
| Model alone, each of 3 tries | 6 of 7 | 0 |
| CyberInvestigator | 7 of 7 | 0 |

The model missed that the orders of other customers were read one by one. Every such request looks
normal alone, and only counting shows it.

**What this means**
- For a small web log, a model alone is nearly as good at finding the attack. The app's lead is one
  step, and its rules were written with this same log, so the test is kind to the app.
- It is one log and one small model. A larger model may find all seven.
- A large log is another matter: APT29 day 1 has 196,081 events and 385 MB, far more than fits into
  one question to a model. Something has to choose the lines first, and that is what the rules do.

## Answering questions

`evals/answers.py` asks three systems the same questions about the web lab and about security in
general. The same small model (Gemini Flash-Lite) writes for all three.

- **Model alone:** may use everything it knows.
- **Ordinary RAG:** the same, plus the eight items nearest in meaning.
- **CyberInvestigator:** in the first two tries it could only say what a stored text or a log line
  proves. That rule has changed since, see below.

In the first two tries a model from another company compares each answer with the fact that a right answer must contain.

**The first try, 40 questions. The app did not win:**

| | Right | Partly | Wrong | Factual answers without a working source |
|---|---|---|---|---|
| Model alone | 60% | 15% | 25% | 20 of 34 |
| Ordinary RAG | 55% | 38% | 8% | 3 of 34 |
| CyberInvestigator | 52% | 28% | 20% | 8 of 34 |

Reading the wrong answers showed why. The search was built to recognise what an intruder did, not
to answer questions, and only the first 220 letters of a page reached the model. So "How do I fix
SQL injection?" never saw the fix, although it was in the graph. Now questions have their own
search: what the question names, what it means, and the links to repairs and defences.

**The second try, 20 questions it had not seen. Still worse:**

| | Right | Partly | Wrong | Factual answers without a working source |
|---|---|---|---|---|
| Model alone | 80% | 10% | 10% | 13 of 16 |
| Ordinary RAG | 60% | 30% | 10% | 1 of 16 |
| CyberInvestigator | 40% | 25% | 35% | 6 of 16 |

This time five of the seven wrong answers were empty, and our own check was the cause. The
second model sometimes returned nothing, which counted as "not proven", and it refused general
knowledge that was not word for word in its source. Both were changed, and general knowledge no longer
needs a source ([decision 11](decisions/0011-general-knowledge.md)).

**The third try, 30 new questions. Level with the model alone:**

| | Right | Partly | Wrong | Factual answers without a working source |
|---|---|---|---|---|
| Model alone | 63% | 33% | 3% | 12 of 26 |
| Ordinary RAG | 70% | 13% | 17% | 2 of 26 |
| CyberInvestigator | 63% | 27% | 10% | 3 of 26 |

The judge was hard on the model alone here: read by hand, several of its "partly" answers are right.
The wrong answers of the app and of RAG had one cause. Both saw the found pages first, and repeated
them also when they did not answer the question. So the order was turned around: the model answers
general questions without seeing the log or any page, and a source is looked for afterwards.

**The fourth try, another 30 new questions, read by hand:**

| | Right | Factual answers without a working source |
|---|---|---|
| Model alone | 28 of 30 | 18 of 26 |
| Ordinary RAG | 25 of 30 | 2 of 26 |
| CyberInvestigator | 26 of 30 | 12 of 26 |

The free limit of the judge ended before it reached the app's answers, so these marks were given by
the person who built the app, who knew which answer came from where. The judge did mark the other two:
53% and 47% right, with most of the rest "partly".

Three of the app's four misses were owners who describe something odd, such as "my friends receive
messages I never wrote". The check took "your account was taken over" for an unproven claim about the
case. That is repaired and those questions are now answered, but they no longer count as unseen.

**What this means**
- For general security questions, the app is about as good as the model inside it, **not better**. The
  numbers are too small to tell the three apart.
- What it adds are sources that work, for about half of its factual answers, and answers about the
  reader's own case that point to a log line.
- In the third and fourth try, `gemini-3.5-flash-lite` also checked the sentences of the app, because
  the free limit of the other company was used up. `gemini-3.6-flash` was the judge.
- The questions were asked without a finished report, so "What should I repair first?" was harder for
  the app than in real use.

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

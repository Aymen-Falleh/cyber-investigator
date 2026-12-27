# QA report

Everything that went wrong while testing the app like a user would, and what was done about it.
Fixed unless the last section says otherwise.

## Who tested what

| Round | How |
|---|---|
| First install | A clean copy, only the README, no keys. Now runs on every change: `make smoke` |
| Log guides | The Docker, Nginx and Linux guides followed word for word on real local services |
| Site owner without logs | "I have no log yet", Vercel, "Earlier", in the browser |
| Doubting analyst | Live case, opens proofs, asks awkward questions, in two languages |
| Developer without keys | Full case with rules and graph only |
| One provider down | Full case with Groq alone |
| Trying to break it | Zip bomb, nested and damaged archives, wrong files, endless lines, hidden instructions in the log and in web pages, refresh during a case, database and search stopped |
| Real public logs | Web, SSH and Linux logs from servers that the app had never seen |
| Repairs | The lab shop attacked again with the repairs on: every attack failed |
| Recorded cases | Every sentence about what happened read next to its log lines, by hand |
| Accessibility | axe-core on ten states, keyboard, reduced motion, phone and laptop sizes |
| Two outside reviews | One of the page (17 faults), one of the engine (20 faults), by readers who had not written the code |

## The serious ones

| Found | Cause | Now |
|---|---|---|
| With a key set, every case failed in Docker | The app could not write to its own folder | The folder is writable, and a failed write no longer stops a case |
| A fresh install never became ready, without a message | A copied folder could not be opened, and the error was lost | Fixed, errors are shown, and tested on every change |
| An unreadable or damaged file was called clean | "No clues" was read as "no sign of an attack" | The answer is "This log cannot tell" |
| A healthy server was accused after one new account | One line counted as a strong sign | New accounts are shown but prove nothing alone |
| An office behind one address was accused of password guessing | A sign-in long after the guessing still counted | Guessing fades after an hour, and proxies are recognised |
| Attacks were missed: WordPress sign-ins, Log4Shell in headers, odd user names, Windows password spraying | Rules looked in the wrong place | Each has a rule and a test |
| Passwords and names could reach a model | Some spellings, such as `--password x` and `%40`, were not recognised | Recognised, and tested |
| Text in a log could become advice ("run this command") | Advice was not checked | Advice needs a published source or an action of the report |
| A sentence that the second model skipped was kept | Missing answers counted as "yes" | They count as "no" |
| The recorded company case said "they disabled security monitoring". Windows Defender had written that setting itself, and the log does not show who asked for it | An alert says what changed. The report added who | Such lines are marked "the log does not show who did this", and code refuses to blame anyone for them |
| "They read passwords", "sensitive files", "to hide their tracks": more than the log shows | The model tells a good story, and the second model let it pass | Code refuses these claims, and the model gets one chance to say only what is shown |
| The report could leave out "what may come next" | The model stopped after the first list | One list per question, and the graph fills in what is still missing |
| "What should I do first?" was sometimes not answered | An answer could not cite the report's own actions | It can |
| General questions such as "What is Log4Shell and how is it fixed?" were called off topic or got a fact about the case | The search was made for clues, and pages were cut before the useful part | Questions have their own search, with repairs and defences |
| Correct answers were thrown away | The second model returned nothing, which counted as "no" | An empty reply goes to the next model |
| Another website could have used the app | Only one browser header was checked | Host and origin are checked |
| A library sent usage data | On by default | Off, and tested |

## Smaller ones

- Failed sign-ins on older Linux systems were not read, so an attacked server got "no sign" without the attempts.
- Asking again and again for one missing file was called a search for hidden pages.
- A damaged archive caused an internal error and left the log on disk.
- A log line of thousands of digits stopped the reader. Endless lines were slow.
- A wrong database password was tried forever instead of reported.
- A refused key was tried again for every question and used up the budget.
- When both free limits were busy for a moment, the report was written without a model. It now waits up to a minute.
- Search being offline was not mentioned in the report.
- The "Case file" button was cut off on phones.
- The guide had no answer when the log was already deleted.
- 129 of 2,372 links to sources were dead. They now lead to the new address or an archived copy.

Every engine fault has a test, most of them in `backend/tests/test_review.py`.

## Known limits

- The guides for Docker and Linux were tried on real systems. The others were compared with the official pages only. Of the web server guide, only the Nginx part was tried.
- A live case needs up to 16 model calls. Gemini's free limit of 500 a day is enough for about 30 cases, Groq's for about ten. After that the report comes from rules and the graph.
- An intruder who triggers a single alert gets "This log cannot tell".
- Rules find about four in ten of the planned techniques in a recorded intrusion. See [the evaluation](evaluation.md).

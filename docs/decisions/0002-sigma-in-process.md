# 2. Run Sigma rules inside the app, and remember repeated results

**Date:** 2026-12-27

**Question:** can open-source rules find a real attack in a large log quickly enough on a small computer?

**Measured on the APT29 day 1 recording** (196,081 events, 4 computers), using 2,240 Windows rules:

| | First version | Now |
|---|---|---|
| Loading rules | 29 s | 7 s |
| Peak memory, one process | 941 MB | 232 MB |
| Whole log | not finished after 75 s | 42 s with 3 processes |

The rules flag 1,843 events and 51 ATT&CK techniques. On the part of the log that both versions covered, their findings were identical.

**Decision:**
- Evaluate rules in Python with pySigma, so no search server is needed.
- Remember results by the fields the rules read. Logs repeat themselves, and this does not change any answer.
- Leave out rules that list more than 500 values. They used 667 MB, against about 80 MB for the rest. They are reported as skipped.

**Known gaps:** known-bad driver fingerprints are not checked. The first step of the attack, opening a disguised screensaver file, is missed by these rules and needs one of our own. The 51 techniques have not yet been scored against the published attack steps, and some are likely to be false alarms.

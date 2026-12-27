# 3. Rank groups with weighted matching, not a graph walk

**Date:** 2026-12-27

**Test:** hide one threat report, then rank all groups using only the techniques it described. 426 reports, split by group into tuning (223) and test (203). Random choice puts the right group in the top five about 3% of the time.

| Method | Tuning top 1 / 3 / 5 | Test top 1 / 3 / 5 |
|---|---|---|
| **Weighted matching (chosen)** | 30.5 / 45.3 / 57.8% | 32.5 / 45.8 / 53.7% |
| Parent techniques only | 17.5 / 35.9 / 42.2% | 22.2 / 32.5 / 41.9% |
| Adding what the group's software can do | 29.6 / 47.5 / 57.8% | 31.0 / 43.8 / 54.7% |
| Graph walk (Personalized PageRank) | 24.2 / 41.3 / 52.5% | 30.5 / 52.2 / 58.1% |
| Four combined | 29.1 / 47.5 / 57.8% | 34.5 / 48.8 / 58.1% |

**Decision:** weighted matching. Nothing clearly beat it on the tuning set, which is the set used to choose. The walk did better on the test set, but choosing it for that reason would make the test meaningless, and with about 200 reports, gaps of a few points can be chance.

**What improved it:** the first version scored 21% top 1 and 49% top 5 over all 426 reports. Applying the rarity weight to both sides, as cosine similarity should, gave about 31% and 56%.

**Limits:** several reports can describe the same incident, so real cases are probably harder. The right group is missing from the top five in almost half of the cases. The app must say "resembles" and never name a culprit.

**Reproduce:** `uv run python ../evals/group_ranking.py enterprise-attack.json` from `backend/`. The other methods were a one-off experiment and are not in the code.

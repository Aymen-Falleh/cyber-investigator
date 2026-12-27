# 5. Name a group only when it clearly leads

**Date:** 2026-12-27

**What went wrong.** In the first full run on the APT29 recording, the report said the methods "strongly resemble" Ke3chang. That was wrong. Ke3chang scored 0.270 and the next group 0.263. APT29, whose methods were being copied, ranked between 62nd and 85th, depending on which clues were used.

**Measured.** How often is the best match right, given how far it leads the second? "Noisy" adds as many common techniques as real ones, because detection rules also over-report.

| Lead over second place | Tuning, clean / noisy | Test, clean / noisy |
|---|---|---|
| under 1.1 times | 20% / 12% | 14% / 16% |
| 1.1 to 1.25 | 27% / 14% | 20% / 27% |
| 1.25 to 1.5 | 35% / 47% | 41% / 42% |
| **over 1.5** | **65% / 73%** | **71% / 72%** |

**Decision**
- Over 1.5 times: the report may say the methods resemble that group, and states the odds.
- 1.25 to 1.5: the group is mentioned, with the warning that such matches are wrong more often than right.
- Below that, or with fewer than six techniques: no name.
- Code writes this section. The model may reject a group, but cannot say that one fits.

**Limits:** the top band is small (11 to 38 reports), so "about 7 in 10" is rough. The reports describe real groups; an unknown group, or someone copying another, will look different.

**Reproduce:** `uv run python ../evals/naming_odds.py enterprise-attack.json` from `backend/`.

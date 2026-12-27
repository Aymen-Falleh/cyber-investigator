# 4. Suggest next steps from similar groups and from steps reported together

**Date:** 2026-12-27

**Test:** take a threat report, hide half of its steps, and remove its whole group from the graph, as if the attacker were unknown. Can ten suggestions recover the hidden half? Each report is split five different ways.

Score: hidden steps found, as a share of the most that ten suggestions could find.

| | Tuning (192 reports, 72 groups) | Test (183 reports, 57 groups) |
|---|---|---|
| Suggest the most common techniques | 22.2% | 26.2% |
| **Similar groups + steps reported together (chosen)** | **30.3%** | **30.9%** |
| Gain, 95% interval | 6.4 to 9.7 points | **3.1 to 6.3 points** |

Methods were compared on the tuning reports only, with one split: similar groups alone 28.6%, steps reported together 28.7%, graph walk 27.0%, adding software 25.3%, the chosen average of the first two 30.3%.

**A mistake worth remembering:** the first run used one random split and showed a test gain of 6 points. Another split showed 4. One split was not enough to trust.

**Limits:** about 70% of the reachable hidden steps are still missed, and the gain over common techniques is modest. The app says "worth checking", never "this will happen next". ATT&CK does not record the order of steps, so this suggests related steps, not strictly later ones.

**Reproduce:** `uv run python ../evals/next_steps.py enterprise-attack.json` from `backend/`.

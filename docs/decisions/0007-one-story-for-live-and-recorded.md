# 7. One story builder for live and recorded cases

**Decision.** The backend sends one list of messages per case (`investigate/story.py`). The frontend
function `buildTale(messages)` turns that list into stars, links, camera shots and captions. A
recorded case is the same list saved to a file.

```mermaid
flowchart LR
  A[Investigator] -->|messages, one by one| S[SSE stream]
  A -->|python -m cyberinv.record| F[cases/name.json]
  S --> T[buildTale]
  F --> T
  T --> C[Clock: the current second]
  C --> N[3D night]
  C --> W[Captions and proof]
  T --> P[Case file on paper]
```

**Why**
- What the visitor sees in the sample is what they get with their own log. There is no separate demo.
- The story is a pure function, so it is tested without a browser.

**Rules that keep it working**
- The timeline only grows. New messages may add beats at the end but never move earlier ones, so a
  live case does not jump. A test replays the recording one message at a time to prove it.
- If the story catches up with the investigation, it waits and says what is being done. It never
  fakes progress.
- Captions come from verified claims or fixed templates. The camera is computed from the points it
  must show, for wide and tall screens alike, and a test checks that they stay in view.
- Only the programs that lead to a serious clue get a star (28 at most), with up to 9 methods and
  4 groups. Everything else stays a point of light.

**Rejected**
- *Hand-made chapters for the sample case.* They looked good but could not follow a live case.
- *A force-directed layout.* It moves when nodes arrive, and position carried no meaning. Now time
  runs to the right, computers are places, and methods and groups hang above the evidence.

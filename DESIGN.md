# Design

**World.** A night flight over four cities. Every light is one event in the log. Ordinary lights go out, clues stay lit, and the break-in rises above them as a constellation.

| Role | Colour |
|---|---|
| Night, background | `#070a12` |
| Ordinary events | moon `#a9bbd6`, street lamp `#d9b98a` |
| Clue, main action | amber `#f0a43c` |
| Serious alert, the way in, the jump | ember `#ff6a3d` |
| Text | paper `#efe6d6` |

**Type.** Spectral Light speaks for the detective. Schibsted Grotesk is the interface. Spline Sans Mono is only for text copied from the log.

**Shapes.** Large gem: where it began. Small gem: raised an alert. Sphere: quiet on its own, suspicious by family.

**Motion.** All movement depends on one story clock (`story/clock.ts`), so it can be paused, rewound and recorded. Nodes beat twice and rest, like a heart. Light crosses a link, then the next node wakes. Reduced motion removes the beat, drift and blur.

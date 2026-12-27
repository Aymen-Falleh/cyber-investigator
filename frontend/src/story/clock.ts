import { create } from "zustand";
import type { Tale } from "./tale";
import { beatAt } from "./tale";

type Clock = {
  t: number;
  playing: boolean;
  exploring: boolean;
  /** Counts every jump in time, so that sound can follow. */
  jumps: number;
  selected: string | null;
  tale: Tale | null;
  tell: (tale: Tale | null) => void;
  seek: (t: number) => void;
  tick: (seconds: number) => void;
  toggle: () => void;
  goTo: (t: number) => void;
  step: (by: 1 | -1) => void;
  explore: (on: boolean) => void;
  select: (id: string | null) => void;
};

/** Everything on screen is a function of `t`, so it can be paused, rewound and recorded. */
export const useClock = create<Clock>((set, get) => {
  const clamp = (t: number) => Math.min(get().tale?.length ?? 0, Math.max(0, t));
  return {
    t: 0,
    playing: false,
    exploring: false,
    jumps: 0,
    selected: null,
    tale: null,
    tell: (tale) => set(tale ? { tale } : { tale, t: 0, playing: false, exploring: false, selected: null }),
    seek: (t) => set({ t: clamp(t) }),
    tick: (seconds) => {
      const { playing, t, tale } = get();
      if (!playing || !tale) return;
      const next = clamp(t + seconds);
      // A live case is not over yet, so the clock waits here for the next message.
      const over = next >= tale.length && tale.finished;
      set(over ? { t: next, playing: false, exploring: true } : { t: next });
    },
    toggle: () =>
      set((s) =>
        s.tale?.finished && s.t >= s.tale.length
          ? { t: 0, playing: true, exploring: false, selected: null }
          : { playing: !s.playing, exploring: false, selected: null },
      ),
    goTo: (t) => set((s) => ({ t: clamp(t), exploring: false, selected: null, jumps: s.jumps + 1 })),
    step: (by) => {
      const { tale, t, goTo } = get();
      if (!tale) return;
      const i = beatAt(tale, t);
      // Going back restarts the current line first, as a music player does.
      const back = t - tale.beats[i].start > 1.5 ? i : i - 1;
      goTo(tale.beats[Math.min(tale.beats.length - 1, Math.max(0, by > 0 ? i + 1 : back))].start + 0.01);
    },
    explore: (exploring) => set((s) => ({ exploring, playing: exploring ? false : s.playing })),
    select: (selected) => set({ selected }),
  };
});

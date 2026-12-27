import { create } from "zustand";
import { CHAPTERS, LENGTH } from "./chapters";

type Clock = {
  t: number;
  playing: boolean;
  exploring: boolean;
  selected: string | null;
  seek: (t: number) => void;
  tick: (seconds: number) => void;
  toggle: () => void;
  goTo: (chapter: number) => void;
  explore: (on: boolean) => void;
  select: (id: string | null) => void;
};

const clamp = (t: number) => Math.min(LENGTH, Math.max(0, t));

/** Everything on screen is a function of `t`, so it can be paused, rewound and recorded. */
export const useClock = create<Clock>((set, get) => ({
  t: 0,
  playing: false,
  exploring: false,
  selected: null,
  seek: (t) => set({ t: clamp(t) }),
  tick: (seconds) => {
    const { playing, t } = get();
    if (!playing) return;
    const next = clamp(t + seconds);
    set(next >= LENGTH ? { t: next, playing: false, exploring: true } : { t: next });
  },
  toggle: () =>
    set((s) =>
      s.t >= LENGTH
        ? { t: 0, playing: true, exploring: false, selected: null }
        : { playing: !s.playing, exploring: false, selected: null },
    ),
  goTo: (i) => set({ t: CHAPTERS[i].start + 0.01, exploring: false, selected: null }),
  explore: (exploring) => set((s) => ({ exploring, playing: exploring ? false : s.playing })),
  select: (selected) => set({ selected }),
}));

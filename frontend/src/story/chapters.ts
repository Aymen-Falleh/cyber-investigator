import type { CaseFile } from "./case";
import type { Sky, Star, Vec3 } from "./layout";
import { CITIES } from "./layout";

export type Shot = { from: Vec3; look: Vec3 };
export type Chapter = {
  id: string;
  name: string;
  start: number;
  length: number;
  say: (file: CaseFile) => string;
  /** The event that proves the line, shown beside it. */
  proof?: (sky: Sky) => Star | undefined;
  shot: Shot;
  /** Camera for tall, narrow screens, where the wide view would cut the story off. */
  tall: Shot;
};

const minutes = (file: CaseFile) =>
  Math.round((Date.parse(file.end) - Date.parse(file.start)) / 60000);
const words = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];
const count = (n: number) => words[n] ?? n.toLocaleString("en");
const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
const named = (sky: Sky, pattern: RegExp) => sky.stars.find((s) => pattern.test(s.name));

const B = CITIES[1];
const raw: Omit<Chapter, "start">[] = [
  {
    id: "scene",
    name: "The scene",
    length: 8,
    say: (f) =>
      `${sentence(count(f.hosts.length))} computers. ${minutes(f)} minutes. ${f.events.toLocaleString("en")} things happened.`,
    shot: { from: [3, 34, 38], look: [1, 0, -10] },
    tall: { from: [3, 50, 56], look: [1, 0, -12] },
  },
  {
    id: "clues",
    name: "The clues",
    length: 9,
    say: (f) =>
      `Almost all of it is ordinary. ${f.flaggedEvents.toLocaleString("en")} of them are not.`,
    shot: { from: [-6, 26, 32], look: [1, 0, -6] },
    tall: { from: [-6, 38, 48], look: [1, 0, -8] },
  },
  {
    id: "door",
    name: "The way in",
    length: 9,
    say: () => "It starts here. A program, dressed up to look like a document.",
    proof: (sky) => sky.stars[0],
    shot: { from: [-15, 7, 13], look: [-8, 2.6, 0] },
    tall: { from: [-17, 8, 19], look: [-9.4, 4.2, 0] },
  },
  {
    id: "chain",
    name: "The chain",
    length: 15,
    say: () => "One program opens another, and each does a little more. Follow the light.",
    proof: (sky) => named(sky, /^sdclt/i),
    shot: { from: [2.9, 8.5, 26.5], look: [3.2, 5.6, 0] },
    tall: { from: [-1, 13, 57], look: [-1, 10, 0] },
  },
  {
    id: "jump",
    name: "The jump",
    length: 9,
    say: () => "Then it signs in to a second computer, using a staff account’s password.",
    proof: (sky) => named(sky, /^psexec/i),
    shot: { from: [20, 16, 27], look: [17, 5.2, -7] },
    tall: { from: [-20, 19, 22], look: [17, 9, -8] },
  },
  {
    id: "theft",
    name: "The theft",
    length: 10,
    say: () => "There it packs up files, locks them with a password, and wipes its tools.",
    proof: (sky) => named(sky, /^rar/i),
    shot: { from: [B[0] + 1, 8.5, B[2] + 17], look: [B[0] + 1.2, 4.6, B[2]] },
    tall: { from: [B[0], 11, B[2] + 33], look: [B[0], 8, B[2]] },
  },
  {
    id: "whole",
    name: "The whole night",
    length: 9,
    say: (f) => `From ${f.events.toLocaleString("en")} events to one story. Every light on this map is a line in the log.`,
    shot: { from: [19, 25, 38], look: [13, 3, -7] },
    tall: { from: [-26, 30, 36], look: [13, 5, -6] },
  },
];

export const CHAPTERS: Chapter[] = raw.map((chapter, i) => ({
  ...chapter,
  start: raw.slice(0, i).reduce((sum, c) => sum + c.length, 0),
}));
export const LENGTH = CHAPTERS.reduce((sum, c) => sum + c.length, 0);

export const chapterAt = (t: number): number =>
  Math.max(0, CHAPTERS.findLastIndex((c) => t >= c.start));
export const chapterOf = (id: string): Chapter => CHAPTERS.find((c) => c.id === id)!;

/** 0 before a moment, 1 after it, easing out in between. */
export function ease(t: number, from: number, length: number): number {
  const x = Math.min(1, Math.max(0, (t - from) / length));
  return 1 - Math.pow(1 - x, 3);
}

/** When each program lights up. Order is real; the pace is set for watching. */
export function litAt(star: Star, sky: Sky): number {
  const home = sky.stars[0].host;
  const chain = chapterOf("chain");
  if (star.order === 0) return chapterOf("door").start + 1.6;
  const group = sky.stars.filter((s) => (s.host === home) === (star.host === home) && s.order !== 0);
  const place = group.indexOf(star) / Math.max(1, group.length - 1);
  if (star.host === home) return chain.start + 0.6 + place * (chain.length - 3);
  const jump = chapterOf("jump");
  if (group[0] === star) return jump.start + 5;
  return chapterOf("theft").start + 0.4 + place * 6;
}

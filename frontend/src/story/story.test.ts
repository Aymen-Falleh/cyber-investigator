import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { asText } from "@/ui/CaseFile";
import { type Message, readPoints } from "./messages";
import { displayName, readable, seenAs } from "./names";
import { placePoints, type Vec3 } from "./place";
import { frame } from "./shot";
import { beatAt, buildTale, span, type Tale } from "./tale";

const messages: Message[] = JSON.parse(readFileSync("public/cases/apt29.json", "utf8"));
const bin = readFileSync("public/cases/apt29.bin");
const points = readPoints(bin.buffer.slice(bin.byteOffset, bin.byteOffset + bin.length));
const tale = buildTale(messages)!;

const web = (...extra: Message[]): Message[] => [
  { type: "scene", title: "a", events: 12, flagged: 1, start: null, end: null, hosts: [], programs: [] },
  { type: "stage", stage: "clues" },
  ...extra,
];
const clue = (id: string, weight: "strong" | "weak"): Message => ({
  type: "clue", id, title: `Clue ${id}`, weight, lines: [Number(id.slice(1))], count: 1, sample: "x",
  techniques: ["T1190"], host: "", at: null, why: "", process: "", author: "",
});
const finished = (answer: "yes" | "no-sign"): Message => ({
  type: "finished", answer, summary: "Sum.", unknown: [], dropped: 0, models: [], limits: [],
});

describe("the recorded web shop", () => {
  const shop: Message[] = JSON.parse(readFileSync("public/cases/shop.json", "utf8"));
  const told = buildTale(shop)!;
  it("names no computer, person or address from the real log", () => {
    expect(JSON.stringify(shop)).not.toMatch(/172\.31\.|proxy-1|shop-1|maria/i);
  });
  it("has a repair for each of the five weaknesses, with its page", () => {
    expect(told.repairs.map((r) => r.weakness).sort()).toEqual(["CWE-22", "CWE-307", "CWE-639", "CWE-78", "CWE-89"]);
    expect(told.repairs.every((r) => told.sources.has(r.source))).toBe(true);
  });
  it("says probably, because a web log cannot prove more", () => {
    expect(told.finished?.answer).toBe("probably");
    expect(told.answers.length).toBeGreaterThan(0);
  });
});

describe("the recorded case", () => {
  it("has one light for every event in the log", () => {
    expect(points.count).toBe(tale.scene.events);
    expect(points.level.filter(Boolean).length).toBe(tale.scene.flagged);
    expect(placePoints(points).every(Number.isFinite)).toBe(true);
  });
  it("starts with the disguised file and shows what the victim saw", () => {
    expect(displayName(tale.stars[0].name)).toBe("cod.3aka3.scr");
    expect(seenAs(tale.stars[0].name)).toBe("rcs.3aka3.doc");
    expect(seenAs("cmd.exe")).toBeNull();
  });
  it("tells every fact with proof that can be opened", () => {
    const facts = tale.beats.filter((b) => tale.chapters[b.chapter].name === "What happened");
    expect(facts.length).toBeGreaterThan(3);
    for (const id of facts.flatMap((b) => b.proof))
      expect(tale.clues.has(id) || tale.programs.has(id) || tale.sources.has(id), id).toBe(true);
  });
  it("never shows a replaced computer name", () => {
    for (const beat of tale.beats) expect(readable(beat.say, tale.scene)).not.toMatch(/HOST-\d/);
    expect(asText(tale)).not.toMatch(/HOST-\d/);
  });
});

describe("the timeline", () => {
  const same = (a: Tale, b: Tale) =>
    a.beats.forEach((beat, i) => expect(b.beats[i]).toMatchObject({ start: beat.start, say: beat.say }));

  it("only grows while a live case is running, so nothing jumps", () => {
    let before: Tale | null = null;
    for (let n = 1; n <= messages.length; n++) {
      const now = buildTale(messages.slice(0, n));
      if (before && now) same(before, now);
      if (before && now)
        for (const star of before.stars)
          expect(now.byId.get(star.id)).toMatchObject({ position: star.position, lit: star.lit });
      before = now ?? before;
    }
    expect(before!.length).toBe(tale.length);
  });
  it("never lights a program before the one that started it", () => {
    for (const link of tale.links.filter((l) => l.kind !== "tie"))
      expect(tale.byId.get(link.to)!.lit).toBeGreaterThan(tale.byId.get(link.from)!.lit);
  });
  it("stays small enough to read, and short enough to watch", () => {
    expect(tale.stars.length).toBeLessThanOrEqual(50);
    expect(tale.length).toBeGreaterThan(60);
    expect(tale.length).toBeLessThan(150);
  });
  it("finds the right line at the edges", () => {
    expect(beatAt(tale, 0)).toBe(0);
    expect(beatAt(tale, tale.length)).toBe(tale.beats.length - 1);
  });
});

describe("other cases", () => {
  it("tells a small web log without computers, times or programs", () => {
    const small = buildTale(web(clue("E1", "strong"), { type: "stage", stage: "theories" }, finished("yes")))!;
    expect(small.beats[0].say.trim()).toBe("12 things happened.");
    expect(small.stars.map((s) => s.id)).toEqual(["E1"]);
    expect(small.links).toEqual([]);
  });
  it("asks about a method by its name, not its number", () => {
    const names = { T1190: "Exploit Public-Facing Application" };
    const looked = buildTale(
      web(
        clue("E1", "strong"),
        { type: "stage", stage: "theories" },
        { type: "theory", id: "G1", name: "Some Group", shared: ["T1190"], unmatched: [], names } as unknown as Message,
        { type: "stage", stage: "checks" },
        { type: "check", number: 1, tool: "search_web", question: "What is the method T1190?", about: [] },
        { type: "source", id: "S1", title: "t", publisher: "www.example.org", url: "https://example.org" } as unknown as Message,
        { type: "checked", number: 1, found: "", links: [], names: {}, sources: ["S1"] },
        { type: "stage", stage: "report" },
      ),
    )!;
    const said = looked.beats.map((b) => b.say);
    expect(said).toContain("What is “Exploit Public-Facing Application”? I read what example.org says.");
  });
  it("does not promise safety when nothing was found", () => {
    const calm = buildTale(web({ type: "stage", stage: "report" }, finished("no-sign")))!;
    expect(calm.beats.at(-1)!.say).toContain("not a guarantee");
    expect(asText(calm)).toContain("No sign");
  });
  it("says how long the log is in plain words", () => {
    const of = (end: string) => span({ ...tale.scene, start: "2026-01-01T00:00:00Z", end });
    expect(of("2026-01-01T00:33:00Z")).toBe("33 minutes.");
    expect(of("2026-01-01T05:00:00Z")).toBe("Five hours.");
    expect(of("2026-01-09T00:00:00Z")).toBe("Eight days.");
  });
});

describe("the camera", () => {
  const fov = 42;
  /** Where a point lands on screen, from -1 to 1 in both directions. */
  function project(p: Vec3, from: Vec3, look: Vec3, aspect: number) {
    const sub = (a: Vec3, b: Vec3): Vec3 => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
    const cross = (a: Vec3, b: Vec3): Vec3 => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
    const unit = (a: Vec3): Vec3 => a.map((v) => v / Math.hypot(...a)) as Vec3;
    const dot = (a: Vec3, b: Vec3) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
    const forward = unit(sub(look, from));
    const right = unit(cross(forward, [0, 1, 0]));
    const up = cross(right, forward);
    const d = sub(p, from);
    const tall = Math.tan((fov * Math.PI) / 360) * dot(d, forward);
    return [dot(d, right) / (tall * aspect), dot(d, up) / tall];
  }
  it.each([16 / 9, 4 / 3, 390 / 844])("keeps everything in focus on a screen of shape %f", (aspect) => {
    for (const beat of tale.beats.filter((b) => aspect > 0.9 || !b.map)) {
      const card = beat.proof.length > 0;
      const { from, look } = frame({ ...beat, beside: card ? "right" : undefined }, fov, aspect);
      for (const p of beat.focus) {
        const [x, y] = project(p, from, look, aspect);
        expect(Math.abs(x), beat.say).toBeLessThan(1);
        expect(Math.abs(y), beat.say).toBeLessThan(1);
        if (card && aspect > 1) expect(x, beat.say).toBeLessThan(0.45);
      }
    }
  });
});

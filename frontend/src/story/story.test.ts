import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type CaseFile, readPoints } from "./case";
import { chapterAt, CHAPTERS, LENGTH, litAt } from "./chapters";
import { buildSky, placePoints } from "./layout";
import { displayName, seenAs } from "./names";

const file: CaseFile = JSON.parse(readFileSync("public/cases/apt29-day1.json", "utf8"));
const bin = readFileSync("public/cases/apt29-day1.bin");
const points = readPoints(bin.buffer.slice(bin.byteOffset, bin.byteOffset + bin.length));
const sky = buildSky(file);

describe("the case", () => {
  it("has one light for every event in the log", () => {
    expect(points.count).toBe(file.events);
    expect(points.level.filter(Boolean).length).toBe(file.flaggedEvents);
    expect(placePoints(points).every(Number.isFinite)).toBe(true);
  });
  it("opens with the disguised file and shows what the victim saw", () => {
    expect(displayName(sky.stars[0].name)).toBe("cod.3aka3.scr");
    expect(seenAs(sky.stars[0].name)).toBe("rcs.3aka3.doc");
    expect(seenAs("cmd.exe")).toBeNull();
  });
  it("joins the two computers with exactly one jump, and has no loose links", () => {
    expect(sky.links.filter((l) => l.jump)).toHaveLength(1);
    expect(sky.links.every((l) => sky.byId.has(l.from) && sky.byId.has(l.to))).toBe(true);
  });
});

describe("the story", () => {
  it("stays small enough to read", () => expect(sky.stars.length).toBeLessThanOrEqual(40));
  it("never lights a program before the one that started it", () => {
    for (const link of sky.links)
      expect(litAt(sky.byId.get(link.to)!, sky)).toBeGreaterThan(litAt(sky.byId.get(link.from)!, sky));
  });
  it("lights every program before the end", () => {
    for (const star of sky.stars) expect(litAt(star, sky)).toBeLessThan(LENGTH);
  });
  it("has proof on screen during the chapter that claims it", () => {
    for (const c of CHAPTERS.filter((c) => c.proof)) {
      const star = c.proof!(sky);
      expect(star, c.id).toBeDefined();
      expect(litAt(star!, sky), c.id).toBeLessThan(c.start + c.length - 2);
    }
  });
  it("finds the right chapter at the edges", () => {
    expect(chapterAt(0)).toBe(0);
    expect(chapterAt(LENGTH)).toBe(CHAPTERS.length - 1);
  });
});

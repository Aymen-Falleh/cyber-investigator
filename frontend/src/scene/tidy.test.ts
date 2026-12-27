import { describe, expect, it } from "vitest";
import { tidy } from "./tidy";

const box = (left: number, top: number, width = 100) => ({ box: { left, top, width, height: 24 }, last: null });

describe("names on the map", () => {
  it("leaves names alone that do not touch", () => {
    expect(tidy([box(10, 10), box(10, 80)], 500)).toEqual([
      { x: 0, y: 0 },
      { x: 0, y: 0 },
    ]);
  });
  it("moves the second of two names on the same spot", () => {
    const [first, second] = tidy([box(200, 200), box(210, 204)], 800);
    expect(first).toEqual({ x: 0, y: 0 });
    expect(Math.abs(second!.y)).toBeGreaterThanOrEqual(20);
  });
  it("writes to the left of a star at the right edge", () => {
    expect(tidy([box(320, 100)], 390)[0]!.x).toBeLessThan(-100);
  });
  it("keeps a place that still works", () => {
    expect(tidy([{ ...box(200, 200), last: { x: 0, y: 20 } }], 800)).toEqual([{ x: 0, y: 20 }]);
  });
  it("works with the rectangles of the browser, whose values are not its own", () => {
    const real = Object.create({ left: 10, top: 10, width: 100, height: 24 });
    expect(tidy([{ box: real, last: null }], 500)).toEqual([{ x: 0, y: 0 }]);
  });
  it("hides a name when there is no room at all", () => {
    const crowd = Array.from({ length: 14 }, () => box(200, 200));
    expect(tidy(crowd, 800).filter((s) => s === null).length).toBeGreaterThan(0);
  });
});

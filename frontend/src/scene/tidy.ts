export type Box = { left: number; top: number; width: number; height: number };
export type Shift = { x: number; y: number };

const GAP = 3;
const STAR = 26; // the space a star and its label's distance take on the other side
const touches = (a: Box, b: Box) =>
  a.left < b.left + b.width + GAP &&
  b.left < a.left + a.width + GAP &&
  a.top < b.top + b.height + GAP &&
  b.top < a.top + a.height + GAP;

/**
 * Moves names apart so that all can be read. The first ones matter most and move least.
 * A name keeps its last place while that is free, or names would jump about as the camera drifts.
 * `null` means that there is no room, so the name has to wait.
 */
export function tidy(names: { box: Box; last: Shift | null }[], width: number): (Shift | null)[] {
  const placed: Box[] = [];
  return names.map(({ box: { left, top, width: wide, height }, last }) => {
    // Copied by name: a rectangle from the browser cannot be spread.
    const box = { left, top, width: wide, height };
    const rows = [0, -1, 1, -2, 2].map((row) => row * (box.height - 4));
    const other = -(box.width + STAR);
    const places = [...rows.map((y) => ({ x: 0, y })), ...rows.map((y) => ({ x: other, y }))];
    const free = (last ? [last, ...places] : places).find((shift) => {
      const moved = { ...box, left: box.left + shift.x, top: box.top + shift.y };
      return moved.left >= 4 && moved.left + moved.width <= width - 4 && !placed.some((p) => touches(p, moved));
    });
    if (free) placed.push({ ...box, left: box.left + free.x, top: box.top + free.y });
    return free ?? null;
  });
}

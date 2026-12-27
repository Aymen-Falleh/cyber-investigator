import type { Points, Program } from "./messages";

export type Vec3 = [number, number, number];

/** Where each computer sits on the night map. The busiest one is nearest the viewer. */
export const CITIES: Vec3[] = [
  [0, 0, 0],
  [31, 0, -15],
  [-27, 0, -21],
  [7, 0, -42],
];
export const CITY_RADIUS = [15, 8.5, 7.5, 6];
export const cityOf = (host: number) => Math.min(Math.max(host, 0), CITIES.length - 1);

/** The space above each city that its part of the story may fill: middle, then half-size. */
const FRAMES: { middle: Vec3; half: Vec3 }[] = [
  { middle: [-1, 7.2, 0], half: [8.6, 4.2, 3] },
  { middle: [31, 6, -15], half: [4.6, 2.8, 2] },
  { middle: [-27, 6, -21], half: [4.2, 2.6, 2] },
  { middle: [7, 5.6, -42], half: [3.8, 2.4, 2] },
];

/** Repeatable pseudo-random number, so the same case always draws the same map. */
export function noise(seed: number): number {
  const x = Math.sin(seed * 127.1 + 311.7) * 43758.5453;
  return x - Math.floor(x);
}

/** How built-up a spot is: a bright centre, a few districts, and dark parks and water. */
function density(x: number, z: number, host: number): number {
  let sum = Math.exp(-(x * x + z * z) / 0.05);
  for (let d = 0; d < 6; d++) {
    const angle = noise(host * 31 + d) * Math.PI * 2;
    const away = 0.25 + noise(host * 17 + d + 0.4) * 0.6;
    const wide = 0.02 + noise(host * 13 + d + 0.8) * 0.07;
    const dx = x - Math.cos(angle) * away;
    const dz = z - Math.sin(angle) * away;
    sum += 0.75 * Math.exp(-(dx * dx + dz * dz) / wide);
  }
  const river = Math.abs(z - 0.22 * Math.sin(x * 4 + host * 2) - 0.12);
  return sum * Math.min(1, river / 0.07) + 0.02;
}

/** Events become the street lights of a city seen from the air. */
export function placePoints(points: Points, out = new Float32Array(points.count * 3), from = 0, to = points.count) {
  for (let i = from; i < to; i++) {
    const host = cityOf(points.host[i]);
    const [cx, , cz] = CITIES[host];
    const reach = CITY_RADIUS[host];
    // Try a few spots and keep the most built-up one, so districts form by themselves.
    let x = 0;
    let z = 0;
    let best = -1;
    for (let k = 0; k < 4; k++) {
      const angle = noise(i + k * 0.113) * Math.PI * 2;
      const radius = Math.sqrt(noise(i + 0.37 + k * 0.071)) * 1.08;
      const tx = Math.cos(angle) * radius;
      const tz = Math.sin(angle) * radius;
      const score = density(tx, tz, host) * (0.35 + noise(i + 0.53 + k * 0.09));
      if (score > best) [x, z, best] = [tx, tz, score];
    }
    const kind = noise(i + 0.61);
    if (kind < 0.8) {
      // Snap to a street. Avenues are rarer and further apart.
      const step = kind < 0.3 ? 0.17 : 0.043;
      const jitter = (noise(i + 0.83) - 0.5) * 0.007;
      if (noise(i + 0.19) < 0.5) x = Math.round(x / step) * step + jitter;
      else z = Math.round(z / step) * step + jitter;
    }
    // Bend the whole grid, because real streets follow the ground.
    const turn = 0.35 + host * 1.3;
    const bx = x + 0.07 * Math.sin(z * 3.1 + host) + 0.03 * Math.sin(z * 8.3);
    const bz = z + 0.08 * Math.sin(x * 2.7 + host * 2) + 0.025 * Math.sin(x * 9.1);
    out[i * 3] = cx + (bx * Math.cos(turn) - bz * Math.sin(turn)) * reach;
    out[i * 3 + 1] = 0;
    out[i * 3 + 2] = cz + (bx * Math.sin(turn) + bz * Math.cos(turn)) * reach;
  }
  return out;
}

const AT_ONCE = 6000; // about one frame of work

/** The same in small portions, so that the page keeps answering while a big log is placed. */
export async function placeAll(points: Points): Promise<Points> {
  const places = new Float32Array(points.count * 3);
  for (let from = 0; from < points.count; from += AT_ONCE) {
    placePoints(points, places, from, Math.min(points.count, from + AT_ONCE));
    await new Promise((done) => setTimeout(done));
  }
  return { ...points, places };
}

/** Stretch or squeeze a set of places so it fills the frame above its city, whatever its size. */
function fit(places: Vec3[], city: number): void {
  const { middle, half } = FRAMES[city];
  for (const axis of [0, 1, 2] as const) {
    const values = places.map((p) => p[axis]);
    const low = Math.min(...values);
    const span = Math.max(...values) - low;
    for (const place of places)
      place[axis] = middle[axis] + (span ? ((place[axis] - low) / span) * 2 - 1 : 0) * half[axis];
  }
}

/** Families of programs as trees that grow to the right, so the eye can follow each step. */
export function placePrograms(programs: Program[]): Map<string, Vec3> {
  const places = new Map<string, Vec3>();
  const known = new Set(programs.map((p) => p.id));
  const children = new Map<string, Program[]>();
  for (const p of programs) {
    const parent = known.has(p.parent) ? p.parent : "";
    children.set(parent, [...(children.get(parent) ?? []), p]);
  }
  let row = 0;
  const grow = (p: Program, depth: number): number => {
    const rows = (children.get(p.id) ?? []).map((child) => grow(child, depth + 1));
    const y = rows.length ? (rows[0] + rows.at(-1)!) / 2 : row++;
    places.set(p.id, [depth + (noise(p.line) - 0.5) * 0.45, -y, Math.sin(p.line) * 1.2]);
    return y;
  };
  for (const root of children.get("") ?? []) grow(root, 0);
  for (const city of CITIES.keys())
    fit(programs.filter((p) => cityOf(p.host) === city).map((p) => places.get(p.id)!), city);
  return places;
}

/** Clues without a program stand in time order, low above their city when it already has a family. */
export function placeClue(index: number, total: number, host: number, crowded: boolean): Vec3 {
  const { middle, half } = FRAMES[cityOf(host)];
  const along = total > 1 ? (index / (total - 1)) * 2 - 1 : 0;
  const wave = Math.sin(index * 2.4 + host);
  if (crowded) return [middle[0] + along * half[0] * 1.15, 1.7 + (index % 3) * 0.75, middle[2] + half[2] + 1.6];
  return [
    middle[0] + along * half[0],
    middle[1] - half[1] * 0.35 + wave * half[1] * 0.55,
    middle[2] + Math.cos(index * 1.7) * half[2],
  ];
}

/** Methods and groups hang above the first city, in two arcs. */
export function placeAbove(index: number, total: number, kind: "technique" | "group"): Vec3 {
  const along = total > 1 ? (index / (total - 1)) * 2 - 1 : 0;
  const [width, height, back] = kind === "group" ? [10, 21, -7] : [13, 15.2, -3];
  // Neighbouring methods hang at different heights, which keeps their names apart.
  const drop = along * along * 1.6 + (kind === "technique" ? (index % 2) * 1.5 : 0);
  return [-1 + along * width, height - drop, back - along * along * 3];
}

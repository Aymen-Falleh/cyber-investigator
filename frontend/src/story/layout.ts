import type { CaseFile, Points, Process } from "./case";

export type Vec3 = [number, number, number];

/** Where each computer sits on the night map. The busiest one is nearest the viewer. */
export const CITIES: Vec3[] = [
  [0, 0, 0],
  [31, 0, -15],
  [-27, 0, -21],
  [7, 0, -42],
];
const CITY_RADIUS = [15, 8.5, 7.5, 6];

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
export function placePoints(points: Points): Float32Array {
  const out = new Float32Array(points.count * 3);
  for (let i = 0; i < points.count; i++) {
    const host = Math.min(points.host[i], CITIES.length - 1);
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

export type Star = Process & { position: Vec3; depth: number; order: number };
export type Link = { from: string; to: string; order: number; jump: boolean };
export type Sky = { stars: Star[]; links: Link[]; byId: Map<string, Star> };

/** The space above each city that its constellation may fill: middle, then half-size. */
const FRAMES: { middle: Vec3; half: Vec3 }[] = [
  { middle: [-1, 7.2, 0], half: [8.6, 4.2, 3] },
  { middle: [31, 6, -15], half: [4.6, 2.8, 2] },
];

/** Stretch or squeeze a family so it always fits its frame, whatever its size. */
function fit(stars: Star[], frame: { middle: Vec3; half: Vec3 }): void {
  for (const axis of [0, 1, 2] as const) {
    const values = stars.map((s) => s.position[axis]);
    const low = Math.min(...values);
    const span = Math.max(...values) - low || 1;
    for (const star of stars)
      star.position[axis] =
        frame.middle[axis] + (((star.position[axis] - low) / span) * 2 - 1) * frame.half[axis];
  }
}

const HELPERS = new Set(["conhost.exe", "cvtres.exe"]);

/** The families that belong to the break-in, leaving out Windows helper programs. */
export function buildSky(file: CaseFile): Sky {
  const first = file.families[0];
  const remote = file.families.find((f) => /^psexesvc/i.test(f.processes[0]?.name ?? ""));
  const stars: Star[] = [];
  const byId = new Map<string, Star>();
  const links: Link[] = [];

  for (const family of [first, remote]) {
    if (!family) continue;
    const shown = family.processes.filter((p) => !HELPERS.has(p.name.toLowerCase()));
    const siblings = new Map<string, number>();
    const [cx, , cz] = CITIES[Math.min(shown[0].host, CITIES.length - 1)];
    const wide = family === first;
    for (const p of shown) {
      const parent = byId.get(p.parent);
      const depth = parent ? parent.depth + 1 : 0;
      const nth = siblings.get(p.parent) ?? 0;
      siblings.set(p.parent, nth + 1);
      const spread = noise(p.line) - 0.5;
      // Up means deeper in the chain; children fan out around their parent.
      const swing = (nth % 2 ? 1 : -1) * Math.ceil(nth / 2) * 0.72 + spread * 0.6;
      const heading = parent ? Math.atan2(parent.position[2] - cz, parent.position[0] - cx) : 0.6;
      const reach = parent ? 2.3 + (nth % 3) * 0.75 : 0;
      const base = parent?.position ?? [cx - (wide ? 6 : 1.5), 2.2, cz + (wide ? 2 : 0)];
      const position: Vec3 = [
        base[0] + Math.cos(heading * 0.35 + swing) * reach,
        base[1] + (parent ? 1.35 + (nth % 4) * 0.35 : 0),
        base[2] + Math.sin(heading * 0.35 + swing) * reach,
      ];
      const star: Star = { ...p, position, depth, order: stars.length };
      stars.push(star);
      byId.set(p.id, star);
      if (parent) links.push({ from: parent.id, to: p.id, order: star.order, jump: false });
    }
    fit(
      stars.filter((star) => star.host === shown[0].host),
      wide ? FRAMES[0] : FRAMES[1],
    );
  }

  // The remote-control tool on one computer and the service it starts on the other.
  const service = stars.find((s) => /^psexesvc/i.test(s.name));
  const tool = service && stars.filter((s) => /^psexec(64)?\.exe$/i.test(s.name) && s.at <= service.at).at(-1);
  if (service && tool)
    links.push({ from: tool.id, to: service.id, order: service.order, jump: true });
  return { stars, links, byId };
}

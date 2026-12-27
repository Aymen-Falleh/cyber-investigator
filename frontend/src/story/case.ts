export type Process = {
  id: string;
  parent: string;
  name: string;
  command: string;
  line: number;
  at: number;
  host: number;
  flagged: boolean;
};
export type Family = { root: string; processes: Process[] };
export type Finding = {
  title: string;
  level: string;
  techniques: string[];
  why: string;
  references: string[];
  author: string;
  at: number;
  host: number;
  process: string;
  count: number;
  lines: number[];
};
export type CaseFile = {
  name: string;
  events: number;
  flaggedEvents: number;
  start: string;
  end: string;
  hosts: string[];
  families: Family[];
  findings: Finding[];
};
export type Points = { count: number; host: Uint8Array; level: Uint8Array; time: Float32Array };

const BYTES_PER_POINT = 4;

/** Four bytes per event: host, flag level, then time as a little-endian 16-bit number. */
export function readPoints(buffer: ArrayBuffer): Points {
  const view = new DataView(buffer);
  const count = Math.floor(buffer.byteLength / BYTES_PER_POINT);
  const host = new Uint8Array(count);
  const level = new Uint8Array(count);
  const time = new Float32Array(count);
  for (let i = 0; i < count; i++) {
    const at = i * BYTES_PER_POINT;
    host[i] = view.getUint8(at);
    level[i] = view.getUint8(at + 1);
    time[i] = view.getUint16(at + 2, true) / 65535;
  }
  return { count, host, level, time };
}

export async function loadCase(name: string): Promise<{ file: CaseFile; points: Points }> {
  const [json, bin] = await Promise.all([
    fetch(`/cases/${name}.json`),
    fetch(`/cases/${name}.bin`),
  ]);
  if (!json.ok || !bin.ok) throw new Error("The case file could not be loaded.");
  return { file: await json.json(), points: readPoints(await bin.arrayBuffer()) };
}

/** What the investigator says, in the order it says it. Mirrors backend `investigate/story.py`. */
export type Program = {
  id: string;
  name: string;
  command: string;
  line: number;
  file?: string;
  row?: number;
  parent: string;
  host: number;
  at: number;
  flagged: boolean;
};
export type Scene = {
  type: "scene";
  title: string;
  events: number;
  flagged: number;
  start: string | null;
  end: string | null;
  hosts: string[];
  programs: Program[];
};
export type Clue = {
  type: "clue";
  id: string;
  title: string;
  weight: "strong" | "medium" | "weak";
  lines: number[];
  file?: string; // filled when several logs were sent together
  row?: number;
  count: number;
  sample: string;
  techniques: string[];
  host: string;
  at: string | null;
  why: string;
  process: string;
  author: string;
};
export type Source = {
  type: "source";
  id: string;
  title: string;
  publisher: string;
  url: string;
  quote: string;
};
export type Theory = {
  type: "theory";
  id: string;
  name: string;
  score: number;
  shared: string[];
  unmatched: string[];
  names: Record<string, string>;
};
export type Check = { type: "check"; number: number; tool: string; question: string; about: string[] };
export type Checked = {
  type: "checked";
  number: number;
  found: string;
  links: [string, string][];
  names: Record<string, string>;
  sources: string[];
};
export type Judged = {
  type: "judged";
  id: string;
  verdict: "fits" | "unclear" | "rejected";
  reason: string;
  supports: string[];
  contradicts: string[];
};
export type Remedy = {
  type: "remedy";
  source: string;
  name: string;
  outcome: string;
  steps: string[];
  risk: string;
  blocks: string[];
  phase: "contain" | "remove" | "reset" | "strengthen";
};
export type Repair = {
  type: "repair";
  weakness: string;
  source: string;
  action: string;
  why: string;
  steps: string[];
  before: string;
  after: string;
  check: string;
  proof: string[];
};
export type Claim = {
  type: "claim";
  section: "happened" | "resembles" | "next" | "do" | "general";
  text: string;
  proof: string[];
  priority: "now" | "soon" | "later" | null;
};
export type Finished = {
  type: "finished";
  answer: "yes" | "probably" | "no-sign" | "not-enough";
  summary: string;
  unknown: string[];
  dropped: number;
  models: string[];
  limits: string[];
};
export type Answered = {
  type: "answered";
  question: string;
  result: "answer" | "cannot_tell" | "off_topic" | "no_model";
  sentences: Claim[];
};
export type StageName = "clues" | "theories" | "checks" | "challenge" | "report";
export type Message =
  | { type: "reading"; events: number }
  | { type: "failed"; reason: string }
  | { type: "stage"; stage: StageName }
  | Scene
  | Clue
  | Source
  | Theory
  | Check
  | Checked
  | Judged
  | Remedy
  | Repair
  | Claim
  | Finished
  | Answered;

export type Points = {
  count: number;
  host: Uint8Array;
  level: Uint8Array;
  time: Float32Array;
  places?: Float32Array; // where each light stands, once worked out
};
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

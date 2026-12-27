import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Message } from "./messages";
import { readable } from "./names";
import { buildTale } from "./tale";
import type { Recording } from "./voice";

const read = <T,>(path: string): T => JSON.parse(readFileSync(path, "utf8"));

describe.each(["shop", "apt29"])("the voice of %s", (name) => {
  const messages = read<Message[]>(`public/cases/${name}.json`);
  const silent = buildTale(messages)!;
  // demo/voice.py reads this list. Run: CAPTIONS=folder npx vitest run src/story/voice.test.ts
  const folder = process.env.CAPTIONS;
  if (folder) {
    const lines = silent.beats.map((b) => [b.say, readable(b.say, silent.scene)]);
    writeFileSync(`${folder}/${name}.json`, JSON.stringify(Object.fromEntries(lines)));
  }

  it.skipIf(!!folder)("has a recording for every line, and time to hear it", () => {
    const recording = read<Recording>(`public/voice/${name}.json`);
    const told = buildTale(messages, recording)!;
    for (const beat of told.beats) {
      const line = recording.lines[beat.say];
      expect(line, beat.say).toBeDefined();
      expect(existsSync(`public/voice/${line.file}`)).toBe(true);
      expect(beat.length).toBeGreaterThan(line.seconds + 0.35);
    }
  });
});

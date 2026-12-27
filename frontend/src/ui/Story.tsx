"use client";
import { useState } from "react";
import { useClock } from "@/story/clock";
import type { Message } from "@/story/messages";
import { readable } from "@/story/names";
import { beatAt, type Tale } from "@/story/tale";
import { Explained } from "./Learn";
import { labelled, Proof } from "./Proof";

const STAGES = {
  clues: "Sorting the clues",
  theories: "Comparing with known groups",
  checks: "Choosing what to check",
  challenge: "Looking for reasons to doubt",
  report: "Checking every sentence against its proof",
};

/** What the investigator is doing right now. Only shown for a live case, and always real. */
export function doing(messages: Message[]): string {
  const last = messages.findLast((m) => ["reading", "scene", "stage", "check"].includes(m.type));
  if (last?.type === "reading") return `Reading the log: ${last.events.toLocaleString("en")} lines so far`;
  if (last?.type === "check") return last.question;
  if (last?.type === "scene") return "Getting the knowledge ready. Only the first start takes a minute";
  if (last?.type === "stage") return STAGES[last.stage];
  return "Opening the log";
}

/** The card beside a line of the story. Keyed by its ids, so it starts at the first proof. */
function Card({ ids, tale }: { ids: string[]; tale: Tale }) {
  const [at, setAt] = useState(0);
  return (
    <aside className="proof" aria-label="Proof">
      <Proof id={ids[at]} tale={tale} />
      {ids.length > 1 && (
        <p className="more">
          {labelled(ids, tale).map(({ id, label }, i) => (
            <button key={id} type="button" aria-pressed={i === at} onClick={() => setAt(i)}>
              {label}
            </button>
          ))}
        </p>
      )}
    </aside>
  );
}

export function Story({ tale }: { tale: Tale }) {
  const index = useClock((s) => beatAt(tale, s.t));
  const selected = useClock((s) => s.selected);
  const exploring = useClock((s) => s.exploring);
  const beat = tale.beats[index];
  const ready = useClock((s) => s.t >= beat.start + 1 || s.exploring);
  // A clue or a program is proven by the log. A method or a group is explained instead.
  const star = selected ? tale.byId.get(selected) : null;
  const topic = star && (star.tone === "method" || star.tone === "suspect") ? star : null;
  const known = selected && (tale.clues.has(selected) || tale.programs.has(selected));
  const ids = known ? [selected] : exploring ? [] : beat.proof;
  return (
    <>
      {/* The outer part stays, because a screen reader only follows what was there before. */}
      <div aria-live="polite">
        <p className="caption" key={beat.start} data-quiet={exploring}>
          {readable(beat.say, tale.scene)}
        </p>
      </div>
      {topic && (
        <aside className="proof" aria-label="Explanation">
          <Explained key={topic.id} id={topic.id} title />
          <p className="more">
            <button type="button" onClick={() => useClock.getState().select(null)}>
              Close
            </button>
          </p>
        </aside>
      )}
      {!topic && ready && ids.length > 0 && <Card key={ids.join()} ids={[...new Set(ids)].slice(0, 4)} tale={tale} />}
    </>
  );
}

export function Controls({
  tale,
  voice,
  map,
  onFile,
  onLeave,
}: {
  tale: Tale;
  voice: { on: boolean; change: () => void } | null;
  map: boolean; // there is a map to look around in
  onFile: () => void;
  onLeave: () => void;
}) {
  const chapter = useClock((s) => tale.beats[beatAt(tale, s.t)].chapter);
  const playing = useClock((s) => s.playing);
  const exploring = useClock((s) => s.exploring);
  const ended = useClock((s) => !!tale.finished && s.t >= tale.length);
  const { toggle, goTo, explore } = useClock.getState();
  return (
    <nav className="controls" aria-label="Story">
      <button type="button" className="play" onClick={toggle}>
        {playing ? "Pause" : ended ? "Watch again" : "Play"}
      </button>
      <ol>
        {tale.chapters.map((c, i) => (
          <li key={c.name}>
            <button
              type="button"
              aria-current={i === chapter ? "step" : undefined}
              onClick={() => goTo(c.start + 0.01)}
            >
              <span>{c.name}</span>
              <Progress start={c.start} length={c.length} />
            </button>
          </li>
        ))}
      </ol>
      {voice && (
        <button type="button" className="plain" aria-pressed={voice.on} onClick={voice.change}>
          Voice
        </button>
      )}
      {map && (
        <button type="button" className="plain" aria-pressed={exploring} onClick={() => explore(!exploring)}>
          Look around
        </button>
      )}
      {tale.finished ? (
        <button type="button" className="main" onClick={onFile}>
          Case file
        </button>
      ) : (
        <button type="button" className="plain" onClick={onLeave}>
          Leave
        </button>
      )}
    </nav>
  );
}

function Progress({ start, length }: { start: number; length: number }) {
  const part = useClock((s) => Math.round(Math.min(1, Math.max(0, (s.t - start) / length)) * 100));
  return <i style={{ transform: `scaleX(${part / 100})` }} />;
}

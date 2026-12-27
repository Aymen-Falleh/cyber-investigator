"use client";
import dynamic from "next/dynamic";
import { useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { type CaseFile, loadCase, type Points } from "@/story/case";
import { chapterAt, CHAPTERS, LENGTH, litAt } from "@/story/chapters";
import { useClock } from "@/story/clock";
import { displayName, seenAs } from "@/story/names";
import { buildSky, type Sky, type Star } from "@/story/layout";

const Night = dynamic(() => import("@/scene/Night").then((m) => m.Night), { ssr: false });

const reduced = "(prefers-reduced-motion: reduce)";
const useStill = () =>
  useSyncExternalStore(
    (changed) => {
      const query = matchMedia(reduced);
      query.addEventListener("change", changed);
      return () => query.removeEventListener("change", changed);
    },
    () => matchMedia(reduced).matches,
    () => false,
  );

const clockTime = (file: CaseFile, at: number) => {
  const start = Date.parse(file.start);
  return new Date(start + at * (Date.parse(file.end) - start)).toISOString().slice(11, 19);
};

function Proof({ star, file }: { star: Star; file: CaseFile }) {
  const alerts = file.findings.filter((f) => f.process === star.id).slice(0, 3);
  const looked = seenAs(star.name);
  return (
    <aside className="proof" aria-label="Proof">
      <h2>{displayName(star.name)}</h2>
      <p className="where">
        Line {star.line.toLocaleString("en")} of the log, {clockTime(file, star.at)} UTC, on{" "}
        computer {star.host + 1}
      </p>
      {looked && (
        <p className="seen">
          On screen it read <strong>{looked}</strong>
        </p>
      )}
      <code>{displayName(star.command) || "No command was recorded."}</code>
      {alerts.map((a) => (
        <p key={a.title} className="alert">
          {a.title}
          {a.techniques[0] && (
            <a
              href={`https://attack.mitre.org/techniques/${a.techniques[0].replace(".", "/")}/`}
              target="_blank"
              rel="noreferrer"
            >
              {a.techniques[0]}
            </a>
          )}
          {a.author && <small>Rule by {a.author}</small>}
        </p>
      ))}
    </aside>
  );
}

function Controls() {
  const chapter = useClock((s) => chapterAt(s.t));
  const playing = useClock((s) => s.playing);
  const exploring = useClock((s) => s.exploring);
  const ended = useClock((s) => s.t >= LENGTH);
  const { toggle, goTo, explore } = useClock.getState();
  return (
    <nav className="controls" aria-label="Story">
      <button type="button" className="play" onClick={toggle}>
        {playing ? "Pause" : ended ? "Watch again" : "Play"}
      </button>
      <ol>
        {CHAPTERS.map((c, i) => (
          <li key={c.id}>
            <button type="button" aria-current={i === chapter ? "step" : undefined} onClick={() => goTo(i)}>
              <span>{c.name}</span>
              <Progress index={i} />
            </button>
          </li>
        ))}
      </ol>
      <button type="button" className="explore" aria-pressed={exploring} onClick={() => explore(!exploring)}>
        Look around
      </button>
    </nav>
  );
}

function Progress({ index }: { index: number }) {
  const { start, length } = CHAPTERS[index];
  const part = useClock((s) => Math.round(Math.min(1, Math.max(0, (s.t - start) / length)) * 100));
  return <i style={{ transform: `scaleX(${part / 100})` }} />;
}

function Story({ file, sky }: { file: CaseFile; sky: Sky }) {
  const index = useClock((s) => chapterAt(s.t));
  const selected = useClock((s) => s.selected);
  const exploring = useClock((s) => s.exploring);
  const chapter = CHAPTERS[index];
  const shown = selected ? sky.byId.get(selected) : exploring ? undefined : chapter.proof?.(sky);
  const lit = useClock((s) => !!shown && (selected !== null || s.t >= litAt(shown, sky)));
  return (
    <>
      <p className="caption" key={chapter.id} aria-live="polite" data-quiet={exploring}>
        {chapter.say(file)}
      </p>
      {shown && lit && <Proof key={shown.id} star={shown} file={file} />}
    </>
  );
}

export function Theatre({ name }: { name: string }) {
  const [data, setData] = useState<{ file: CaseFile; points: Points } | null>(null);
  const [failed, setFailed] = useState(false);
  const [begun, setBegun] = useState(false);
  const still = useStill();
  const sky = useMemo(() => data && buildSky(data.file), [data]);

  useEffect(() => {
    loadCase(name).then(setData, () => setFailed(true));
  }, [name]);

  useEffect(() => {
    // Lets the recorder step through the story frame by frame.
    Object.assign(window, { story: useClock });
    const keys = (e: KeyboardEvent) => {
      if (!begun || (e.target as HTMLElement).closest("button, a, input")) return;
      const { toggle, goTo, t, explore, exploring } = useClock.getState();
      if (e.key === " ") toggle();
      else if (e.key === "ArrowRight") goTo(Math.min(CHAPTERS.length - 1, chapterAt(t) + 1));
      else if (e.key === "ArrowLeft") goTo(Math.max(0, chapterAt(t) - 1));
      else if (e.key === "Escape" && exploring) explore(false);
      else return;
      e.preventDefault();
    };
    addEventListener("keydown", keys);
    return () => removeEventListener("keydown", keys);
  }, [begun]);

  return (
    <main data-begun={begun}>
      <div className="sky">{data && sky && <Night points={data.points} sky={sky} still={still} />}</div>
      <p className="mark">CyberInvestigator</p>
      {!begun && (
        <section className="opening">
          <h1>Every break‑in leaves a trail.</h1>
          <p>
            This is a real recording of a staged attack, one light for every line in the log. Watch
            it being solved.
          </p>
          {failed ? (
            <p role="alert">
              The case could not be loaded. Check your connection, then reload the page.
            </p>
          ) : (
            <button
              type="button"
              disabled={!data}
              onClick={() => {
                setBegun(true);
                useClock.setState({ playing: true });
              }}
            >
              {data ? "Open the case" : "Loading the case"}
            </button>
          )}
        </section>
      )}
      {begun && data && sky && (
        <>
          <Story file={data.file} sky={sky} />
          <Controls />
        </>
      )}
    </main>
  );
}

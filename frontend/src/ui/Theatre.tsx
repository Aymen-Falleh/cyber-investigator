"use client";
import dynamic from "next/dynamic";
import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { useClock } from "@/story/clock";
import { useCase } from "@/story/open";
import { useVoice } from "@/story/voice";
import { CaseFile } from "./CaseFile";
import { canDraw, NoNight } from "./NoNight";
import { Opening } from "./Opening";
import { Controls, doing, Story } from "./Story";
import { Voice } from "./Voice";

const Night = dynamic(() => import("@/scene/Night").then((m) => m.Night), {
  ssr: false,
});
const SAMPLES = { shop: "A hacked web shop", apt29: "A company network" };
const FIRST = "apt29"; // its lights are the sky behind the opening screen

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

export function Theatre() {
  const { file, replay, follow, investigate, ask, close } = useCase();
  const [begun, setBegun] = useState(false);
  const [reading, setReading] = useState(false);
  const still = useStill();
  const [flat, setFlat] = useState(false);
  const [voice, changeVoice] = useVoice();
  const tale = useClock((s) => s.tale);
  const ended = useClock((s) => !!s.tale?.finished && s.t >= s.tale.length);
  const waiting = useClock((s) => !!file?.live && !s.tale?.finished && s.t >= (s.tale?.length ?? 0));

  const start = useCallback(() => {
    setBegun(true);
    setReading(false);
    useClock.setState({ playing: true });
  }, []);
  const leave = useCallback(() => {
    setBegun(false);
    setReading(false);
    close();
    void replay(FIRST);
  }, [close, replay]);

  useEffect(() => {
    // Lets the recorder step through the story frame by frame.
    Object.assign(window, { story: useClock });
    /* eslint-disable react-hooks/set-state-in-effect */
    if (!canDraw()) setFlat(true);
    const id = /^#case=([\w-]+)$/.exec(location.hash)?.[1];
    // Reading the address once, when the page opens, is what this effect is for.
    if (id) {
      follow(id);
      start();
    } else void replay(FIRST);
    /* eslint-enable react-hooks/set-state-in-effect */
  }, [follow, replay, start]);

  // The story ends by handing over the case file.
  const [handed, setHanded] = useState(false);
  if (ended !== handed) {
    setHanded(ended);
    if (ended) setReading(true);
  }

  useEffect(() => {
    const keys = (e: KeyboardEvent) => {
      if (!begun || reading || (e.target as HTMLElement).closest("button, a, input, summary")) return;
      const { toggle, step, explore, exploring } = useClock.getState();
      if (e.key === " ") toggle();
      else if (e.key === "ArrowRight") step(1);
      else if (e.key === "ArrowLeft") step(-1);
      else if (e.key === "Escape" && exploring) explore(false);
      else return;
      e.preventDefault();
    };
    addEventListener("keydown", keys);
    return () => removeEventListener("keydown", keys);
  }, [begun, reading]);

  const failed = file?.problem && file.live;
  return (
    <main data-begun={begun} data-reading={reading}>
      <div className="sky">
        {flat && tale && <NoNight opening={!begun} />}
        {!flat && file?.points && tale && (
          <Night
            key={file.id}
            points={file.points}
            tale={tale}
            still={still}
            opening={!begun}
            onLost={() => setFlat(true)}
          />
        )}
      </div>
      <p className="mark">CyberInvestigator</p>
      {!begun || failed ? (
        <Opening
          problem={file?.problem ?? null}
          samples={SAMPLES}
          onSample={(name) => {
            if (file?.id !== name) void replay(name);
            start();
          }}
          onLog={async (logs) => {
            const wrong = await investigate(logs);
            if (!wrong) start();
            return wrong;
          }}
        />
      ) : (
        <>
          {tale && !reading && <Story tale={tale} />}
          {tale && voice && file?.recording && <Voice tale={tale} recording={file.recording} />}
          {waiting && file && (
            <p className="doing" role="status" data-early={!tale}>
              {doing(file.messages)}
            </p>
          )}
          {tale && (
            <Controls
              tale={tale}
              map={!flat}
              onFile={() => setReading(true)}
              onLeave={leave}
              voice={file?.recording ? { on: voice, change: changeVoice } : null}
            />
          )}
          {tale?.finished && reading && (
            <CaseFile
              tale={tale}
              onClose={() => setReading(false)}
              onLeave={leave}
              onAsk={file?.live ? ask : undefined}
            />
          )}
        </>
      )}
    </main>
  );
}

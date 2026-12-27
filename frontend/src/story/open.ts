"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { useClock } from "./clock";
import { type Message, type Points, readPoints } from "./messages";
import { placeAll } from "./place";
import { buildTale, type Tale } from "./tale";
import type { Recording } from "./voice";

export type Case = {
  id: string;
  live: boolean;
  messages: Message[];
  points: Points | null;
  recording: Recording | null; // only recorded cases have a voice
  dark: boolean; // the lights could not be loaded, so there is no map
  problem: string | null;
};
const LOST = "The connection to the app was lost. Check that it is still running, then try again.";
const TRIES = 3; // for the lights, before the story goes on without a map
const UPDATE_EVERY = 120; // ms, so hundreds of messages do not rebuild the story one by one

const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));

async function lightsOf(id: string): Promise<Points | null> {
  for (let n = 1; n <= TRIES; n++) {
    const reply = await fetch(`/api/cases/${id}/points`).catch(() => null);
    if (reply?.ok) return placeAll(readPoints(await reply.arrayBuffer()));
    await pause(n * 700);
  }
  return null;
}

async function reasonOf(reply: Response): Promise<string> {
  const body = await reply.json().catch(() => null);
  return typeof body?.detail === "string" ? body.detail : LOST;
}

/** Opens a recorded case, or follows a live one. Both arrive as the same kind of messages. */
export function useCase() {
  const [file, setFile] = useState<Case | null>(null);
  const stop = useRef<() => void>(() => {});
  /** Goes up with every case. A late answer that belongs to an earlier one is dropped. */
  const turn = useRef(0);

  const begin = useCallback((id: string, live: boolean) => {
    stop.current();
    useClock.getState().tell(null);
    setFile({ id, live, messages: [], points: null, recording: null, dark: false, problem: null });
    const mine = ++turn.current;
    return (part: Partial<Case>, tale?: Tale | null) => {
      if (turn.current !== mine) return;
      if (tale) useClock.getState().tell(tale);
      setFile((c) => c && { ...c, ...part });
    };
  }, []);

  const replay = useCallback(
    async (name: string) => {
      const change = begin(name, false);
      try {
        const [said, lights, voice] = await Promise.all(
          [`/cases/${name}.json`, `/cases/${name}.bin`, `/voice/${name}.json`].map((url) => fetch(url)),
        );
        if (!said.ok || !lights.ok) throw new Error();
        const messages = (await said.json()) as Message[];
        const points = await placeAll(readPoints(await lights.arrayBuffer()));
        const recording = voice.ok ? ((await voice.json()) as Recording) : null;
        change({ messages, points, recording }, buildTale(messages, recording ?? undefined));
      } catch {
        change({ problem: "The case could not be loaded. Check your connection, then reload the page." });
      }
    },
    [begin],
  );

  const follow = useCallback(
    (id: string) => {
      const change = begin(id, true);
      const messages: Message[] = [];
      let timer = 0;
      let asked = false;
      const stream = new EventSource(`/api/cases/${id}/events`);
      const update = () => {
        timer = 0;
        change({ messages: [...messages] }, buildTale(messages));
        if (!asked && messages.some((m) => m.type === "scene")) {
          asked = true;
          void lightsOf(id).then((points) => change(points ? { points } : { dark: true }));
        }
      };
      stream.onmessage = (event) => {
        const message = JSON.parse(event.data) as Message;
        messages.push(message);
        if (message.type === "failed") change({ problem: message.reason });
        timer ||= window.setTimeout(update, UPDATE_EVERY);
      };
      stream.addEventListener("end", () => stream.close());
      stream.onerror = async () => {
        // The browser reconnects by itself, and the server continues where it stopped.
        if (stream.readyState !== EventSource.CLOSED) return;
        const reply = await fetch(`/api/cases/${id}/points`).catch(() => null);
        change({ problem: reply && !reply.ok ? await reasonOf(reply) : LOST });
      };
      stop.current = () => {
        stream.close();
        clearTimeout(timer);
      };
    },
    [begin],
  );

  /** Returns what went wrong, or null when the investigation has started. */
  const investigate = useCallback(
    async (logs: File[]): Promise<string | null> => {
      const body = new FormData();
      for (const log of logs) body.append("file", log);
      try {
        const reply = await fetch("/api/cases", { method: "POST", body });
        if (!reply.ok) return await reasonOf(reply);
        const { id } = (await reply.json()) as { id: string };
        history.replaceState(null, "", `#case=${id}`);
        follow(id);
        return null;
      } catch {
        return LOST;
      }
    },
    [follow],
  );

  /** Returns what went wrong, or null when the answer was added to the case. */
  const ask = useCallback(
    async (text: string): Promise<string | null> => {
      if (!file) return LOST;
      const mine = turn.current;
      try {
        const reply = await fetch(`/api/cases/${file.id}/questions`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text }),
        });
        if (!reply.ok) return await reasonOf(reply);
        const messages = [...file.messages, ...((await reply.json()) as Message[])];
        if (turn.current !== mine) return null; // the reader has moved on to another case
        useClock.getState().tell(buildTale(messages));
        setFile((c) => c && { ...c, messages });
        return null;
      } catch {
        return LOST;
      }
    },
    [file],
  );

  const close = useCallback(() => {
    stop.current();
    turn.current++;
    history.replaceState(null, "", location.pathname);
    useClock.getState().tell(null);
    setFile(null);
  }, []);

  useEffect(() => () => stop.current(), []);
  return { file, replay, follow, investigate, ask, close };
}

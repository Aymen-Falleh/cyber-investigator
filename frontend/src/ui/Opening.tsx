"use client";
import { useEffect, useRef, useState } from "react";

type Health = { status: string; models: string[]; web_search: boolean } | null;

export function Opening({
  onLog,
  onSample,
  problem,
}: {
  onLog: (file: File) => Promise<string | null>;
  onSample: () => void;
  problem: string | null;
}) {
  const [health, setHealth] = useState<Health | "waiting">("waiting");
  const [over, setOver] = useState(false);
  const [sending, setSending] = useState(false);
  const [wrong, setWrong] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const offline = health === null;

  useEffect(() => {
    fetch("/api/health")
      .then((r) => (r.ok ? r.json() : null))
      .then(setHealth, () => setHealth(null));
  }, []);

  const send = async (file: File | undefined) => {
    if (!file || offline || sending) return;
    setSending(true);
    setWrong(null);
    setWrong(await onLog(file));
    setSending(false);
  };
  const sendRef = useRef(send);
  useEffect(() => {
    sendRef.current = send;
  });
  useEffect(() => {
    // The whole window is the drop area, so nobody has to aim.
    const drag = (e: DragEvent) => {
      e.preventDefault();
      setOver(e.type === "dragover");
      if (e.type === "drop") void sendRef.current(e.dataTransfer?.files[0]);
    };
    const names = ["dragover", "dragleave", "drop"] as const;
    names.forEach((name) => addEventListener(name, drag));
    return () => names.forEach((name) => removeEventListener(name, drag));
  }, []);

  const error = wrong ?? problem;
  return (
    <section className="opening" data-over={over}>
      <h1>{over ? "Let go to start." : "Was I hacked?"}</h1>
      <p>
        Give me a log. I read every line, test each theory, and show you the proof: what happened, what
        it resembles, and what to do now.
      </p>
      {error && <p role="alert">{error}</p>}
      <div className="choices">
        <button type="button" className="main" disabled={offline || sending} onClick={() => input.current?.click()}>
          {sending ? "Opening the log" : "Check my log"}
        </button>
        <button type="button" className="plain" onClick={onSample}>
          Watch a solved case
        </button>
        <input
          ref={input}
          type="file"
          hidden
          onChange={(e) => {
            void send(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
      </div>
      <p className="fine">
        {offline
          ? "Checking your own log needs the app to run on your computer. See the README to start it."
          : "Text, .gz or .zip, up to 200 MB. The log stays on this computer. AI models only see the suspicious lines, with names, addresses and passwords replaced. The solved case is a real recording of a staged attack."}
        {health && health !== "waiting" && health.models.length === 0 && " No AI key is set, so you get a shorter report."}
      </p>
    </section>
  );
}

"use client";
import { useEffect, useRef, useState } from "react";
import type { Claim, Remedy, Scene } from "@/story/messages";
import { displayName, readable } from "@/story/names";
import type { Tale } from "@/story/tale";
import { distinct, nameOf, Proof } from "./Proof";

const ANSWERS = {
  yes: "Yes, someone got in.",
  probably: "Probably, yes.",
  "no-sign": "No sign of a break‑in.",
  "not-enough": "This log cannot tell.",
};
const WHEN = [
  ["now", "Now, to stop the damage"],
  ["soon", "Soon, to close the way in"],
  ["later", "Later, so it does not happen again"],
] as const;
const PHASES = {
  contain: "Contain",
  remove: "Remove",
  reset: "Reset",
  strengthen: "Strengthen",
};

/** One sentence with the proof it rests on, opened in place. */
function Line({ claim, tale, done, onDone }: { claim: Claim; tale: Tale; done?: boolean; onDone?: () => void }) {
  const [open, setOpen] = useState<string | null>(null);
  const text = readable(claim.text, tale.scene);
  return (
    <li data-done={done}>
      {onDone ? (
        <label>
          <input type="checkbox" checked={done} onChange={onDone} />
          <span>{text}</span>
        </label>
      ) : (
        <p>{text}</p>
      )}
      <p className="cites">
        {distinct(claim.proof, tale).map((id) => (
          <button key={id} type="button" aria-expanded={open === id} onClick={() => setOpen(open === id ? null : id)}>
            {nameOf(id, tale)}
          </button>
        ))}
      </p>
      {open && (
        <div className="exhibit">
          <Proof id={open} tale={tale} />
        </div>
      )}
    </li>
  );
}

function RemedyLine({ remedy, tale }: { remedy: Remedy; tale: Tale }) {
  const source = tale.sources.get(remedy.source);
  return (
    <details>
      <summary>
        <b>{PHASES[remedy.phase]}</b> {remedy.name}
      </summary>
      <p>{remedy.outcome}</p>
      {remedy.steps.length > 0 && (
        <ol>
          {remedy.steps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
      )}
      {remedy.risk && <p className="risk">Before you start: {remedy.risk}</p>}
      {source && (
        <a href={source.url} target="_blank" rel="noreferrer">
          Full instructions from {source.publisher}
        </a>
      )}
    </details>
  );
}

/** The heading already says yes, so the summary should not say it again. */
const plainly = (summary: string, scene: Scene) => {
  const text = readable(summary, scene).replace(/^yes[,.:]?\s+/i, "");
  return text.charAt(0).toUpperCase() + text.slice(1);
};

/** The case as plain text, to paste into a message or a ticket. */
export function asText(tale: Tale): string {
  const say = (text: string) => readable(text, tale.scene);
  const part = (title: string, section: Claim["section"]) => {
    const lines = tale.claims.filter((c) => c.section === section);
    if (!lines.length) return [];
    return [`\n${title}`, ...lines.map((c) => `- ${say(c.text)} [${distinct(c.proof, tale).map((p) => nameOf(p, tale)).join(", ")}]`)];
  };
  const { answer, summary, unknown } = tale.finished!;
  const cited = new Set(tale.claims.flatMap((c) => c.proof));
  const pages = [...tale.sources.values()].filter((s) => cited.has(s.id));
  return [
    ANSWERS[answer],
    plainly(summary, tale.scene),
    ...part("What happened", "happened"),
    ...part("What it resembles", "resembles"),
    ...part("What to do", "do"),
    ...part("Check for these too", "next"),
    ...(unknown.length ? ["\nStill unknown", ...unknown.map((u) => `- ${say(u)}`)] : []),
    ...(pages.length ? ["\nSources", ...pages.map((s) => `- ${s.title}: ${s.url}`)] : []),
  ].join("\n");
}

export function CaseFile({ tale, onClose, onLeave }: { tale: Tale; onClose: () => void; onLeave: () => void }) {
  const sheet = useRef<HTMLElement>(null);
  const [done, setDone] = useState<Set<string>>(new Set());
  const [copied, setCopied] = useState<"" | "Copied" | "Copying failed. Use Print instead.">("");
  const { answer, summary, unknown, limits, dropped, models } = tale.finished!;
  const of = (section: Claim["section"]) => tale.claims.filter((c) => c.section === section);
  const scene = tale.scene;
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    sheet.current?.focus({ preventScroll: true });
    return () => before?.focus({ preventScroll: true });
  }, []);
  const tick = (text: string) =>
    setDone((old) => {
      const next = new Set(old);
      if (!next.delete(text)) next.add(text);
      return next;
    });
  const copy = () =>
    navigator.clipboard.writeText(asText(tale)).then(
      () => setCopied("Copied"),
      () => setCopied("Copying failed. Use Print instead."),
    );
  const clues = [...tale.clues.values()];
  const plan = WHEN.map(([when, title]) => ({ title, claims: of("do").filter((c) => c.priority === when) }));

  return (
    <article
      className="file"
      ref={sheet}
      tabIndex={-1}
      aria-labelledby="answer"
      onKeyDown={(e) => e.key === "Escape" && onClose()}
    >
      <div className="tools">
        <button type="button" onClick={onClose}>
          Back to the map
        </button>
        <button type="button" onClick={copy}>
          Copy as text
        </button>
        <button type="button" onClick={() => print()}>
          Print
        </button>
        <button type="button" onClick={onLeave}>
          New case
        </button>
        <span role="status">{copied}</span>
      </div>
      <header>
        <h1 id="answer">{ANSWERS[answer]}</h1>
        <p>{plainly(summary, scene)}</p>
      </header>

      {plan.some((p) => p.claims.length > 0) && (
        <section>
          <h2>What to do</h2>
          {plan.map(
            ({ title, claims }) =>
              claims.length > 0 && (
                <div key={title}>
                  <h3 className="when">{title}</h3>
                  <ul className="todo">
                    {claims.map((c) => (
                      <Line key={c.text} claim={c} tale={tale} done={done.has(c.text)} onDone={() => tick(c.text)} />
                    ))}
                  </ul>
                </div>
              ),
          )}
        </section>
      )}
      {tale.remedies.length > 0 && (
        <section>
          <h2>Step by step</h2>
          <p>Official instructions for removing an intruder like this one, in the order to do them.</p>
          {tale.remedies.map((r) => (
            <RemedyLine key={r.name} remedy={r} tale={tale} />
          ))}
        </section>
      )}
      {of("happened").length > 0 && (
        <section>
          <h2>{answer === "no-sign" ? "What was tried" : "What happened"}</h2>
          <ol className="facts">
            {of("happened").map((c) => (
              <Line key={c.text} claim={c} tale={tale} />
            ))}
          </ol>
        </section>
      )}
      {of("resembles").length > 0 && (
        <section>
          <h2>What it resembles</h2>
          <ul className="facts">
            {of("resembles").map((c) => (
              <Line key={c.text} claim={c} tale={tale} />
            ))}
          </ul>
        </section>
      )}
      {of("next").length > 0 && (
        <section>
          <h2>Check for these too</h2>
          <p>Similar intruders often did these things as well. They may have been missed.</p>
          <ul className="facts">
            {of("next").map((c) => (
              <Line key={c.text} claim={c} tale={tale} />
            ))}
          </ul>
        </section>
      )}
      <section>
        <h2>What this cannot tell you</h2>
        <ul className="plain-list">
          {[...unknown, ...limits].map((u) => (
            <li key={u}>{readable(u, scene)}</li>
          ))}
          {dropped > 0 && (
            <li>
              {dropped} {dropped === 1 ? "sentence was" : "sentences were"} left out because the proof did not hold.
            </li>
          )}
          <li>
            {models.length
              ? "An AI model wrote the sentences, so it can be wrong. Open the proof before you act on something important."
              : "No AI model was used. This report comes from detection rules and published knowledge."}
          </li>
        </ul>
      </section>
      {clues.length > 0 && (
        <section>
          <details>
            <summary>
              <b>All {clues.length} clues</b> in the order they were found
            </summary>
            <table>
              <thead>
                <tr>
                  <th>Line</th>
                  <th>Clue</th>
                  <th>Weight</th>
                </tr>
              </thead>
              <tbody>
                {clues.map((c) => (
                  <tr key={c.id}>
                    <td>{c.lines[0].toLocaleString("en")}</td>
                    <td>
                      {c.title}
                      <code>{displayName(c.sample).slice(0, 160)}</code>
                    </td>
                    <td>{c.weight}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        </section>
      )}
    </article>
  );
}

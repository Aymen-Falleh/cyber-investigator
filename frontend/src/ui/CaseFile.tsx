"use client";
import { useEffect, useRef, useState } from "react";
import type { Claim, Remedy, Repair, Scene } from "@/story/messages";
import { displayName, readable } from "@/story/names";
import type { Tale } from "@/story/tale";
import { Line } from "./Line";
import { labelled, nameOf } from "./Proof";
import { Questions } from "./Questions";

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

/** How to close one weakness for good, with the change in code and a way to check it. */
function RepairCard({ repair, tale }: { repair: Repair; tale: Tale }) {
  const source = tale.sources.get(repair.source);
  return (
    <li>
      <h3>{repair.action}</h3>
      <p>{repair.why}</p>
      <ol>
        {repair.steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      <figure>
        <figcaption>Weak</figcaption>
        <pre tabIndex={0}>{repair.before}</pre>
        <figcaption>Repaired</figcaption>
        <pre tabIndex={0}>{repair.after}</pre>
      </figure>
      <p>
        <b>Check it yourself.</b> {repair.check} Only try this on your own
        system.
      </p>
      {source && (
        <a href={source.url} target="_blank" rel="noreferrer">
          {source.title}, {source.publisher}
        </a>
      )}
    </li>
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
    return [
      `\n${title}`,
      ...lines.map(
        (c) =>
          `- ${say(c.text)} [${labelled(c.proof, tale)
            .map((p) => p.label)
            .join(", ")}]`,
      ),
    ];
  };
  const { answer, summary, unknown, limits } = tale.finished!;
  const cited = new Set(tale.claims.flatMap((c) => c.proof));
  const pages = [...tale.sources.values()].filter((s) => cited.has(s.id));
  return [
    ANSWERS[answer],
    plainly(summary, tale.scene),
    ...part("What happened", "happened"),
    ...part("What it resembles", "resembles"),
    ...part("What to do", "do"),
    ...tale.repairs.map(
      (r) =>
        `\n${r.action}\n${r.steps.map((s, i) => `${i + 1}. ${s}`).join("\n")}\nCheck: ${r.check}`,
    ),
    ...(tale.remedies.length ? ["\nRemove the intruder"] : []),
    ...tale.remedies.map((r) =>
      [
        `- ${PHASES[r.phase]}: ${r.name}`,
        ...r.steps.map((s, i) => `  ${i + 1}. ${s}`),
        ...(r.risk ? [`  Before you start: ${r.risk}`] : []),
        `  ${tale.sources.get(r.source)?.url ?? ""}`,
      ].join("\n"),
    ),
    ...part("Check for these too", "next"),
    ...(unknown.length + limits.length
      ? ["\nWhat this cannot tell you", ...[...unknown, ...limits].map((u) => `- ${say(u)}`)]
      : []),
    ...(pages.length
      ? ["\nSources", ...pages.map((s) => `- ${s.title}: ${s.url}`)]
      : []),
  ].join("\n");
}

export function CaseFile({
  tale,
  done,
  onDone,
  onClose,
  onLeave,
  onAsk,
}: {
  tale: Tale;
  done: Set<string>; // the actions that were ticked off
  onDone: (text: string) => void;
  onClose: () => void;
  onLeave: () => void;
  onAsk?: (question: string) => Promise<string | null>;
}) {
  const sheet = useRef<HTMLElement>(null);
  const [copied, setCopied] = useState<
    "" | "Copied" | "Copying failed. Use Print instead."
  >("");
  const { answer, summary, unknown, limits, dropped, models } = tale.finished!;
  const of = (section: Claim["section"]) =>
    tale.claims.filter((c) => c.section === section);
  const scene = tale.scene;
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    sheet.current?.focus({ preventScroll: true });
    return () => before?.focus({ preventScroll: true });
  }, []);
  useEffect(() => {
    // Paper cannot be unfolded, so the instructions are opened before they are printed.
    const unfold = () => sheet.current?.querySelectorAll("details").forEach((d) => (d.open = true));
    addEventListener("beforeprint", unfold);
    return () => removeEventListener("beforeprint", unfold);
  }, []);
  const copy = () =>
    navigator.clipboard.writeText(asText(tale)).then(
      () => setCopied("Copied"),
      () => setCopied("Copying failed. Use Print instead."),
    );
  const clues = [...tale.clues.values()];
  const plan = WHEN.map(([when, title]) => ({
    title,
    claims: of("do").filter((c) => c.priority === when),
  }));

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
                      <Line
                        key={c.text}
                        claim={c}
                        tale={tale}
                        done={done.has(c.text)}
                        onDone={() => onDone(c.text)}
                      />
                    ))}
                  </ul>
                </div>
              ),
          )}
        </section>
      )}
      {tale.repairs.length > 0 && (
        <section>
          <h2>Close the way in</h2>
          <p>
            The log points to{" "}
            {tale.repairs.length === 1 ? "this weakness" : "these weaknesses"}.
            The examples are short and may look different in your code.
          </p>
          <ol className="repairs">
            {tale.repairs.map((r) => (
              <RepairCard key={r.weakness} repair={r} tale={tale} />
            ))}
          </ol>
        </section>
      )}
      {tale.remedies.length > 0 && (
        <section>
          <h2>Remove the intruder</h2>
          <p>
            Official instructions for an intruder like this one, in the order to
            do them.
          </p>
          {tale.remedies.map((r) => (
            <RemedyLine key={r.name} remedy={r} tale={tale} />
          ))}
        </section>
      )}
      <Questions tale={tale} onAsk={onAsk} />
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
          <p>
            Similar intruders often did these things as well. They may have been
            missed.
          </p>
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
              {dropped} {dropped === 1 ? "sentence was" : "sentences were"} left
              out because the proof did not hold.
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
                    <td>
                      {c.file
                        ? nameOf(c.id, tale)
                        : c.lines[0].toLocaleString("en")}
                    </td>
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

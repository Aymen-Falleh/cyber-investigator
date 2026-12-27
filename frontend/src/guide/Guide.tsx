"use client";
import { useEffect, useRef, useState } from "react";
import {
  CHECKED,
  fill,
  GONE,
  type Guide as Place,
  GUIDES,
  type Step,
  type When,
  WHENS,
  type Worry,
  WORRIES,
} from "./guides";

function Choice<T extends string>({
  legend,
  options,
  value,
  onChange,
}: {
  legend: string;
  options: { id: T; name: string; about?: string }[];
  value: T | null;
  onChange: (id: T) => void;
}) {
  return (
    <fieldset className="choice">
      <legend>{legend}</legend>
      {options.map((o) => (
        <label key={o.id}>
          <input type="radio" name={legend} checked={value === o.id} onChange={() => onChange(o.id)} />
          <span>
            {o.name}
            {o.about && <small>{o.about}</small>}
          </span>
        </label>
      ))}
    </fieldset>
  );
}

function Command({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="command">
      <code>{text}</code>
      <button
        type="button"
        onClick={async () => {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          setTimeout(() => setCopied(false), 1600);
        }}
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

function StepLine({ step, place, name }: { step: Step; place: Place; name: string }) {
  return (
    <li>
      <h3>{step.title}</h3>
      <p>{step.why}</p>
      {step.command && <Command text={fill(step.command, place, name)} />}
      {step.note && <p>{step.note}</p>}
      {step.source && (
        <a href={step.source.url} target="_blank" rel="noreferrer">
          {step.source.label}
        </a>
      )}
    </li>
  );
}

/** Helps someone who has no log yet: where it runs, what to protect, and which commands save it. */
export function Guide({ onClose, onChoose, offline }: { onClose: () => void; onChoose: () => void; offline: boolean }) {
  const [place, setPlace] = useState<Place | null>(null);
  const [worry, setWorry] = useState<Worry>("check");
  const [when, setWhen] = useState<When>("unsure");
  const [name, setName] = useState("");
  const sheet = useRef<HTMLElement>(null);
  const found = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    sheet.current?.focus({ preventScroll: true });
    const close = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    addEventListener("keydown", close);
    return () => {
      removeEventListener("keydown", close);
      // The button behind the sheet can only take the focus once it is no longer inert.
      requestAnimationFrame(() => before?.focus({ preventScroll: true }));
    };
  }, [onClose]);

  const trouble = WORRIES.find((w) => w.id === worry)!;
  const steps = place?.steps(when).filter((s) => !s.only || s.only.includes(worry)) ?? [];
  return (
    <article className="file guide" ref={sheet} tabIndex={-1} aria-label="How to get your log">
      <nav className="tools">
        <button type="button" onClick={onClose}>
          Back
        </button>
        {place && (
          <>
            <button type="button" onClick={() => found.current?.scrollIntoView()}>
              Go to the steps
            </button>
            <button type="button" onClick={() => print()}>
              Print
            </button>
          </>
        )}
      </nav>
      <header>
        <h1>Let’s get your log.</h1>
        <p>
          A log is a file where a system writes down what happens. You run the commands yourself, and they only read or
          copy.
        </p>
      </header>
      <section>
        <Choice
          legend="Where does it run?"
          options={GUIDES}
          value={place?.id ?? null}
          onChange={(id) => setPlace(GUIDES.find((g) => g.id === id)!)}
        />
        <Choice legend="What made you worry?" options={WORRIES} value={worry} onChange={setWorry} />
        <Choice legend="When did it start?" options={WHENS} value={when} onChange={setWhen} />
      </section>
      {place && (
        <div key={place.id} className="found" ref={found}>
          <section>
            <h2>First, protect the evidence</h2>
            <ul className="plain-list">
              {trouble.first && (
                <li>
                  {trouble.first}{" "}
                  {trouble.source && (
                    <a href={trouble.source.url} target="_blank" rel="noreferrer">
                      {trouble.source.label}
                    </a>
                  )}
                </li>
              )}
              {place.gone?.includes(when) && (
                <li>
                  The log of that time is probably deleted by now. Save what is left, then read the last part of this
                  page.
                </li>
              )}
              {place.protect.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </section>
          <section>
            <h2>Then, save the log</h2>
            {place.blank && (
              <label className="blank">
                {place.blank.label}
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={place.blank.example}
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>
            )}
            <ol className="steps">
              {steps.map((step) => (
                <StepLine key={step.title} step={step} place={place} name={name} />
              ))}
            </ol>
          </section>
          <section>
            <h2>Now give it to me</h2>
            <p>Choose all the logs you saved, together. I put them in order of time and read them as one story.</p>
            <button type="button" className="main" onClick={onChoose} disabled={offline}>
              Check my logs
            </button>
            {offline && <p>This needs the app to run on your computer. See the README to start it.</p>}
          </section>
          <section>
            <h2>If the log is already gone</h2>
            <p>Then nobody can prove what happened, and neither can I. Act as if someone was inside:</p>
            <ul className="plain-list">
              {GONE.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </section>
          <section>
            <p>{place.better}</p>
            <p>
              {place.tried
                ? `The commands were tried on a real system and compared with the official pages on ${CHECKED}.`
                : `The commands were compared with the official pages on ${CHECKED}, but not tried on every system.`}
            </p>
          </section>
        </div>
      )}
    </article>
  );
}

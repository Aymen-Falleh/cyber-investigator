"use client";
import { useState } from "react";
import type { Answered } from "@/story/messages";
import type { Tale } from "@/story/tale";
import { Line } from "./Line";

const IDEAS = [
  "How did they get in?",
  "Did they take any data?",
  "What should I do first?",
  "Explain this to someone who is not technical.",
];
const EMPTY = {
  answer: "",
  cannot_tell: "The evidence does not answer this.",
  off_topic: "I can only answer questions about this case and how to stay safe.",
  no_model: "No AI model could be reached. Wait a minute, then ask again.",
};

/** The reader's own questions. Every sentence of an answer carries its proof, like the report. */
export function Questions({ tale, onAsk }: { tale: Tale; onAsk?: (text: string) => Promise<string | null> }) {
  const [text, setText] = useState("");
  const [waiting, setWaiting] = useState<string | null>(null);
  const [wrong, setWrong] = useState<string | null>(null);
  if (!onAsk && !tale.answers.length) return null;

  const ask = async (question: string) => {
    if (!onAsk || waiting || question.trim().length < 3) return;
    setWaiting(question);
    setWrong(null);
    const problem = await onAsk(question.trim());
    setWaiting(null);
    setWrong(problem);
    if (!problem) setText("");
  };
  const asked = new Set(tale.answers.map((a) => a.question));
  const ideas = IDEAS.filter((idea) => !asked.has(idea));
  return (
    <section className="ask">
      <h2>{onAsk ? "Ask about this case" : "Questions about this case"}</h2>
      <ol className="answers" aria-live="polite">
        {tale.answers.map((a, i) => (
          <Answer key={i} answered={a} tale={tale} />
        ))}
        {waiting && (
          <li>
            <h3>{waiting}</h3>
            <p className="looking">Looking at the evidence</p>
          </li>
        )}
      </ol>
      {onAsk && (
        <>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void ask(text);
            }}
          >
            <label htmlFor="question">Your question, in any language</label>
            <div>
              <input id="question" value={text} maxLength={600} autoComplete="off" onChange={(e) => setText(e.target.value)} />
              <button type="submit" className="main" disabled={!!waiting}>
                Ask
              </button>
            </div>
          </form>
          {wrong && <p role="alert">{wrong}</p>}
          {!waiting && ideas.length > 0 && (
            <p className="ideas">
              {ideas.map((idea) => (
                <button key={idea} type="button" onClick={() => void ask(idea)}>
                  {idea}
                </button>
              ))}
            </p>
          )}
        </>
      )}
    </section>
  );
}

function Answer({ answered, tale }: { answered: Answered; tale: Tale }) {
  const { question, result, sentences } = answered;
  return (
    <li>
      <h3>{question}</h3>
      {result !== "answer" && <p>{EMPTY[result]}</p>}
      <ul>
        {sentences.map((s) => (
          <Line key={s.text} claim={s} tale={tale} />
        ))}
      </ul>
    </li>
  );
}

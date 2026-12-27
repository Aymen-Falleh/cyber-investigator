"use client";
import { useState } from "react";
import type { Claim } from "@/story/messages";
import { readable } from "@/story/names";
import type { Tale } from "@/story/tale";
import { labelled, Proof } from "./Proof";

/** One sentence with the proof it rests on, opened in place. */
export function Line({ claim, tale, done, onDone }: { claim: Claim; tale: Tale; done?: boolean; onDone?: () => void }) {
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
        {labelled(claim.proof, tale).map(({ id, label }) => (
          <button key={id} type="button" aria-expanded={open === id} onClick={() => setOpen(open === id ? null : id)}>
            {label}
          </button>
        ))}
        {claim.section === "general" && !claim.proof.length && <span>General knowledge, without a source here</span>}
      </p>
      {open && (
        <div className="exhibit">
          <Proof id={open} tale={tale} />
        </div>
      )}
    </li>
  );
}

"use client";
import { useState } from "react";
import type { Claim } from "@/story/messages";
import { readable } from "@/story/names";
import type { Tale } from "@/story/tale";
import { distinct, nameOf, Proof } from "./Proof";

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

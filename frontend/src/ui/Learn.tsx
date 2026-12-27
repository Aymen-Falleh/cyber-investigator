"use client";
import { useEffect, useId, useState } from "react";

type Page = { name: string; url: string };
type About = Page & {
  id: string;
  kind: string;
  description: string;
  used_by: number;
  uses: number;
  defences: Page[];
};

/** Where an item is explained when the app itself cannot do it. */
const official = (id: string) =>
  `https://attack.mitre.org/${/^T/.test(id) ? "techniques" : /^S/.test(id) ? "software" : "groups"}/${id.replace(".", "/")}/`;

const asked = new Map<string, Promise<About>>();
function read(id: string): Promise<About> {
  const known = asked.get(id);
  if (known) return known;
  const answer = fetch(`/api/about/${id}`).then((reply) => {
    if (!reply.ok) throw new Error(reply.statusText);
    return reply.json() as Promise<About>;
  });
  asked.set(id, answer);
  answer.catch(() => asked.delete(id)); // so that a later click tries again
  return answer;
}

const many = (n: number, one: string, more: string) => `${n.toLocaleString("en")} ${n === 1 ? one : more}`;

/** A method, group or tool explained for somebody who has never heard of it. */
export function Explained({ id, title = false }: { id: string; title?: boolean }) {
  const [about, setAbout] = useState<About | "failed" | null>(null);
  useEffect(() => {
    let left = false;
    read(id).then(
      (found) => !left && setAbout(found),
      () => !left && setAbout("failed"),
    );
    return () => {
      left = true;
    };
  }, [id]);
  if (about === null) return <p className="where">Looking it up…</p>;
  if (about === "failed")
    return (
      <p className="where">
        No explanation is available right now.{" "}
        <a href={official(id)} target="_blank" rel="noreferrer">
          Read about {id} at MITRE
        </a>
      </p>
    );
  const Name = title ? "h3" : "strong";
  return (
    <>
      <Name>{about.name}</Name>
      <p className="where">
        {about.kind === "Technique"
          ? `A method seen with ${many(about.used_by, "known group", "known groups")}`
          : `Known for ${many(about.uses, "method", "methods")}`}
      </p>
      <p className="told">{about.description}</p>
      {about.defences.length > 0 && (
        <p className="where">
          What stops it:{" "}
          {about.defences.map((d, i) => (
            <span key={d.url}>
              {i > 0 && ", "}
              <a href={d.url} target="_blank" rel="noreferrer">
                {d.name}
              </a>
            </span>
          ))}
        </p>
      )}
      <p className="where">
        <a href={about.url} target="_blank" rel="noreferrer">
          Read more at MITRE ATT&CK
        </a>
      </p>
    </>
  );
}

/** The short codes beside a clue. Each one opens its explanation in place. */
export function Methods({ ids }: { ids: string[] }) {
  const [open, setOpen] = useState<string | null>(null);
  const card = useId();
  return (
    <>
      <span className="methods">
        {ids.map((id) => (
          <button
            key={id}
            type="button"
            aria-expanded={open === id}
            aria-controls={open === id ? card : undefined}
            aria-label={`What is ${id}?`}
            onClick={() => setOpen(open === id ? null : id)}
          >
            {id}
          </button>
        ))}
      </span>
      {open && (
        <div className="learn" id={card} role="status">
          <Explained id={open} />
        </div>
      )}
    </>
  );
}

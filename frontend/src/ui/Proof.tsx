import type { Clue, Program, Source } from "@/story/messages";
import { computer, displayName, readable, seenAs } from "@/story/names";
import type { Tale } from "@/story/tale";
import { Methods } from "./Learn";

const time = (iso: string) => new Date(iso).toISOString().slice(11, 19);
type Place = { file?: string; row?: number };
/** Several logs are read as one, so a line is given with its own file. */
const place = ({ file, row }: Place, line: number) =>
  file ? `line ${(row ?? line).toLocaleString("en")} of ${file}` : `line ${line.toLocaleString("en")} of the log`;
const Outside = ({ href, children }: { href: string; children: React.ReactNode }) => (
  <a href={href} target="_blank" rel="noreferrer">
    {children}
  </a>
);

const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

function ProgramProof({ program, tale }: { program: Program; tale: Tale }) {
  const { start, end, hosts } = tale.scene;
  const at = start && end ? Date.parse(start) + program.at * (Date.parse(end) - Date.parse(start)) : null;
  const looked = seenAs(program.name);
  const alerts = [...tale.clues.values()].filter((c) => c.process === program.id).slice(0, 2);
  return (
    <>
      <h3>{displayName(program.name)}</h3>
      <p className="where">
        Program start, {place(program, program.line)}
        {at !== null && `, ${time(new Date(at).toISOString())} UTC`}
        {hosts.length > 1 && `, ${computer(tale.scene, program.host)}`}
      </p>
      {looked && (
        <p className="seen">
          On screen it read <strong>{looked}</strong>
        </p>
      )}
      <code>{displayName(program.command) || "No command was recorded."}</code>
      {alerts.map((a) => (
        <div key={a.id} className="alert">
          {a.title} <Methods ids={a.techniques.slice(0, 2)} />
        </div>
      ))}
    </>
  );
}

function ClueProof({ clue, tale }: { clue: Clue; tale: Tale }) {
  const host = tale.scene.hosts.length > 1 ? tale.scene.hosts.indexOf(clue.host) : -1;
  return (
    <>
      <h3>{clue.title}</h3>
      <p className="where">
        {capital(place(clue, clue.lines[0]))}
        {clue.count > 1 && `, seen ${clue.count.toLocaleString("en")} times`}
        {clue.at && `, first at ${time(clue.at)} UTC`}
        {host >= 0 && `, ${computer(tale.scene, host)}`}
      </p>
      <code>{displayName(clue.sample)}</code>
      <div className="alert why">
        {readable(clue.why, tale.scene)} <Methods ids={clue.techniques.slice(0, 2)} />
        {clue.author && <small>Detection rule by {clue.author}</small>}
      </div>
    </>
  );
}

const SourceProof = ({ source }: { source: Source }) => (
  <>
    <h3>{source.title}</h3>
    <p className="where">Published by {source.publisher}</p>
    {source.quote && <blockquote>{source.quote}</blockquote>}
    <p className="alert">
      <Outside href={source.url}>Read it at {source.publisher}</Outside>
    </p>
  </>
);

/** What a claim rests on: a line of the log, a program start, or a published page. */
export function Proof({ id, tale }: { id: string; tale: Tale }) {
  const clue = tale.clues.get(id);
  const program = tale.programs.get(id);
  const source = tale.sources.get(id);
  if (clue) return <ClueProof clue={clue} tale={tale} />;
  if (program) return <ProgramProof program={program} tale={tale} />;
  if (source) return <SourceProof source={source} />;
  return null;
}

/** Every proof once, each with a label of its own, so none of them hides behind another. */
export function labelled(ids: string[], tale: Tale): { id: string; label: string }[] {
  const all = [...new Set(ids)];
  const names = all.map((id) => nameOf(id, tale));
  return all.map((id, i) => {
    if (names.indexOf(names[i]) === names.lastIndexOf(names[i])) return { id, label: names[i] };
    const program = tale.programs.get(id);
    const more = program
      ? `line ${(program.row ?? program.line).toLocaleString("en")}`
      : (tale.clues.get(id)?.title ?? tale.sources.get(id)?.title ?? id);
    return { id, label: `${names[i]}, ${more.length > 48 ? `${more.slice(0, 46).trimEnd()}…` : more}` };
  });
}

/** A few words that say what is behind a proof id. */
export function nameOf(id: string, tale: Tale): string {
  const clue = tale.clues.get(id);
  if (clue?.file) return `${clue.file}, line ${(clue.row ?? 0).toLocaleString("en")}`;
  if (clue) return `Line ${clue.lines[0].toLocaleString("en")}`;
  return displayName(tale.programs.get(id)?.name ?? tale.sources.get(id)?.publisher ?? id);
}

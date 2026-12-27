import type {
  Answered,
  Checked,
  Claim,
  Clue,
  Finished,
  Judged,
  Message,
  Program,
  Remedy,
  Repair,
  Scene,
  Source,
  Theory,
} from "./messages";
import { computer } from "./names";
import { NO_VOICE } from "./voice";
import { CITIES, CITY_RADIUS, cityOf, placeAbove, placeClue, placePrograms, type Vec3 } from "./place";

export type Tone = "start" | "alert" | "quiet" | "method" | "suspect";
export type Star = {
  id: string;
  name: string;
  tone: Tone;
  position: Vec3;
  order: number;
  /** When it wakes up, and when it steps back into the dark. */
  lit: number;
  out: number;
};
export type Link = { from: string; to: string; kind: "step" | "jump" | "tie"; lit: number; out: number };
export type Beat = {
  start: number;
  length: number;
  chapter: number;
  say: string;
  proof: string[];
  focus: Vec3[];
  turn: number;
  tilt: number;
  /** Shows the whole map. A phone shows only its first city, or the lights would be too far. */
  map: boolean;
};
export type Chapter = { name: string; start: number; length: number };

/** Everything the screen shows. The same messages always give the same tale. */
export type Tale = {
  scene: Scene;
  stars: Star[];
  byId: Map<string, Star>;
  links: Link[];
  beats: Beat[];
  chapters: Chapter[];
  length: number;
  /** When the ordinary lights go out and the clues wake up. */
  sink: number;
  finished: Finished | null;
  answers: Answered[];
  clues: Map<string, Clue>;
  programs: Map<string, Program>;
  sources: Map<string, Source>;
  theories: Theory[];
  verdicts: Judged[];
  claims: Claim[];
  remedies: Remedy[];
  repairs: Repair[];
};

const MAX_PROGRAMS = 28;
const MAX_METHODS = 9;
const MAX_FACTS = 7;
const MAX_COMPARISONS = 2;
const HELPERS = new Set(["conhost.exe", "cvtres.exe"]);
const MOVES = /^(T1021|T1569|T1570)/; // methods that reach another computer
const NEVER = Number.POSITIVE_INFINITY;

const WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];
export const count = (n: number) => WORDS[n] ?? n.toLocaleString("en");
const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
const many = (n: number, one: string, more = `${one}s`) => `${count(n)} ${n === 1 ? one : more}`;

/** Long enough to read the line and then look at what it points to. */
export const readingTime = (text: string) =>
  Math.min(9, Math.max(4.6, 1.8 + text.split(/\s+/).length * 0.3));

export function span(scene: Scene): string {
  if (!scene.start || !scene.end) return "";
  const minutes = (Date.parse(scene.end) - Date.parse(scene.start)) / 60000;
  if (minutes < 1) return "Less than a minute.";
  if (minutes < 120) return `${sentence(many(Math.round(minutes), "minute"))}.`;
  if (minutes < 72 * 60) return `${sentence(many(Math.round(minutes / 60), "hour"))}.`;
  return `${sentence(many(Math.round(minutes / 1440), "day"))}.`;
}

/** The programs worth showing: those behind clues, and the ones that started them. */
export function choosePrograms(scene: Scene, clues: Clue[]): Program[] {
  const byId = new Map(scene.programs.map((p) => [p.id, p]));
  const chosen = new Set<string>();
  const strongFirst = [...clues].sort((a, b) => Number(b.weight === "strong") - Number(a.weight === "strong"));
  const wanted = [...strongFirst.map((c) => c.process), ...scene.programs.map((p) => p.id)];
  for (const id of wanted) {
    const line: string[] = [];
    for (let p = byId.get(id); p && !chosen.has(p.id) && !line.includes(p.id); p = byId.get(p.parent))
      line.push(p.id);
    const helper = byId.get(id) && HELPERS.has(byId.get(id)!.name.toLowerCase());
    if (!helper && chosen.size + line.length <= MAX_PROGRAMS) line.forEach((p) => chosen.add(p));
  }
  return scene.programs.filter((p) => chosen.has(p.id));
}

const cityEdge = (scene: Scene): Vec3[] => {
  const cities = new Set(scene.hosts.map((_, host) => cityOf(host)));
  cities.add(0);
  return [...cities].flatMap((c) => {
    const [x, , z] = CITIES[c];
    const r = CITY_RADIUS[c] * (c === 0 ? 0.75 : 0.3);
    return [[x - r, 0, z], [x + r, 0, z], [x, 0, z - r], [x, 0, z + r]] as Vec3[];
  });
};

/**
 * Build the story so far. Later messages only ever add to the end, so a live case can be watched
 * with the same code as a recorded one: the clock waits at the end until there is more.
 */
export function buildTale(messages: Message[], recording = NO_VOICE): Tale | null {
  const scene = messages.find((m): m is Scene => m.type === "scene");
  if (!scene) return null;
  const reached = new Set(messages.flatMap((m) => (m.type === "stage" ? [m.stage] : [])));
  const of = <T extends Message["type"]>(type: T) =>
    messages.filter((m): m is Extract<Message, { type: T }> => m.type === type);
  const clues = of("clue");
  const finished = of("finished")[0] ?? null;

  const tale: Tale = {
    scene,
    stars: [],
    byId: new Map(),
    links: [],
    beats: [],
    chapters: [],
    length: 0,
    sink: NEVER,
    finished,
    answers: of("answered"),
    clues: new Map(clues.map((c) => [c.id, c])),
    programs: new Map(scene.programs.map((p) => [p.id, p])),
    sources: new Map(of("source").map((s) => [s.id, s])),
    theories: of("theory"),
    verdicts: of("judged"),
    claims: of("claim"),
    remedies: of("remedy"),
    repairs: of("repair"),
  };

  const chapter = (name: string) => tale.chapters.push({ name, start: tale.length, length: 0 });
  const beat = (say: string, options: Partial<Beat> = {}): Beat => {
    const made: Beat = {
      start: tale.length,
      length: readingTime(say),
      chapter: tale.chapters.length - 1,
      say,
      proof: [],
      focus: cityEdge(scene),
      turn: 0.08,
      tilt: 0.56,
      map: !options.focus,
      ...options,
    };
    // Nobody should be cut off, so a line stays until it has been read aloud.
    made.length = Math.max(made.length, (recording.lines[say]?.seconds ?? 0) + 0.9);
    tale.beats.push(made);
    tale.length += made.length;
    tale.chapters[made.chapter].length += made.length;
    return made;
  };
  const add = (star: Omit<Star, "order" | "out">) => {
    const made = { ...star, order: tale.stars.length, out: NEVER };
    tale.stars.push(made);
    tale.byId.set(made.id, made);
    return made;
  };
  const tie = (from: string, to: string, lit: number, kind: Link["kind"] = "tie") => {
    if (tale.byId.has(from) && tale.byId.has(to)) tale.links.push({ from, to, kind, lit, out: NEVER });
  };

  // 1. The scene
  chapter("The scene");
  const machines = scene.hosts.length ? `${sentence(many(scene.hosts.length, "computer"))}. ` : "";
  beat(`${machines}${span(scene)} ${scene.events.toLocaleString("en")} things happened.`, {
    length: 7,
  });
  if (!reached.has("theories") && !reached.has("report")) return tale;

  // 2. The clues
  chapter("The clues");
  const serious = clues.filter((c) => c.weight !== "weak");
  tale.sink = tale.length + 0.4;
  beat(
    serious.length
      ? `Almost all of it is ordinary. ${scene.flagged.toLocaleString("en")} ${scene.flagged === 1 ? "line is" : "lines are"} not.`
      : "The ordinary lights go out. Nothing serious is left burning.",
    { length: 7.5, tilt: 0.62 },
  );
  // Programs that belong together, then the clues that have no program of their own.
  const programs = choosePrograms(scene, serious);
  const places = placePrograms(programs);
  const shown = new Set(programs.map((p) => p.id));
  // A short list is shown whole, so the smaller clues of a small case are seen too.
  const worth = serious.length && clues.length > 8 ? serious : clues;
  const alone = worth
    .filter((c) => !shown.has(c.process))
    .sort((a, b) => Number(b.weight === "strong") - Number(a.weight === "strong"))
    .slice(0, programs.length ? 8 : 14)
    .sort((a, b) => a.lines[0] - b.lines[0]);
  const told = alone.length + worth.filter((c) => shown.has(c.process)).length;
  const which =
    told < worth.length ? `The ${count(told)} most serious of ${count(worth.length)} clues` : many(told, "clue");
  // A log that names no computer has its own place on the map, after the named ones.
  const hostOf = (c: Clue) => (c.host ? Math.max(0, scene.hosts.indexOf(c.host)) : scene.hosts.length);
  type Step = { id: string; host: number; line: number };
  const steps: Step[] = [
    ...programs.map((p) => ({ id: p.id, host: p.host, line: p.line })),
    ...alone.map((c) => ({ id: c.id, host: hostOf(c), line: c.lines[0] })),
  ].sort((a, b) => a.line - b.line);

  if (steps.length) {
    const lit = new Map<string, number>();
    const hosts = [...new Set(steps.map((s) => s.host))];
    const position = new Map<string, Vec3>(programs.map((p) => [p.id, places.get(p.id)!]));
    for (const c of alone) {
      const beside = alone.filter((o) => hostOf(o) === hostOf(c));
      const crowded = programs.some((p) => p.host === hostOf(c));
      position.set(c.id, placeClue(beside.indexOf(c), beside.length, hostOf(c), crowded));
    }
    // One computer at a time, in the order the trail reaches them.
    hosts.forEach((host, n) => {
      const here = steps.filter((s) => s.host === host);
      const length = Math.min(14, Math.max(4.6, 3 + here.length * 0.42));
      here.forEach((s, i) => lit.set(s.id, tale.length + (n ? 2 : 1.4) + (i / here.length) * (length - 3)));
      const say =
        n > 0
          ? `The trail continues on ${computer(scene, host)}.`
          : programs.length > 2
            ? "One program opens another, and each does a little more. Follow the light."
            : `${sentence(which)}, in the order ${told === 1 ? "it was" : "they were"} left behind.`;
      const focus = here.map((s) => position.get(s.id)!);
      beat(say, { length, focus, turn: n % 2 ? 0.22 : -0.12, tilt: 0.2 });
    });
    for (const p of programs)
      add({
        id: p.id,
        name: p.name,
        tone: p.id === programs[0].id ? "start" : p.flagged ? "alert" : "quiet",
        position: position.get(p.id)!,
        lit: lit.get(p.id)!,
      });
    for (const c of alone)
      add({
        id: c.id,
        name: c.title,
        tone: c.id === steps[0].id ? "start" : c.weight === "weak" ? "quiet" : "alert",
        position: position.get(c.id)!,
        lit: lit.get(c.id)!,
      });
    for (const p of programs) tie(p.parent, p.id, lit.get(p.id)!, "step");
    if (!programs.length)
      alone.slice(1).forEach((c, i) => tie(alone[i].id, c.id, lit.get(c.id)!, "step"));
    // Light jumps to another computer only when the log shows a method that reaches one.
    if (serious.some((c) => c.techniques.some((t) => MOVES.test(t))))
      for (const host of new Set(steps.map((s) => s.host))) {
        const first = steps.find((s) => s.host === host)!;
        const before = steps.filter((s) => s.line < first.line && s.host !== host).at(-1);
        if (before) tie(before.id, first.id, lit.get(first.id)!, "jump");
      }
  }

  /** The star that stands for a proof id, if it has one on the map. */
  const starOf = (id: string) => tale.byId.get(id) ?? tale.byId.get(tale.clues.get(id)?.process ?? "");

  // 3. The suspects
  if (reached.has("checks") && tale.theories.length) {
    chapter("The suspects");
    const groups = tale.theories;
    const start = tale.length;
    const used = new Map<string, Set<string>>(); // method -> stars that show it
    for (const c of serious)
      for (const t of c.techniques) {
        const star = starOf(c.id);
        if (star) used.set(t, (used.get(t) ?? new Set()).add(star.id));
      }
    const methods = [...new Set(groups.flatMap((g) => g.shared))]
      .filter((t) => used.has(t))
      .slice(0, MAX_METHODS);
    methods.forEach((t, i) => {
      const name = groups.find((g) => g.names[t])?.names[t] ?? t;
      add({ id: t, name, tone: "method", position: placeAbove(i, methods.length, "technique"), lit: start + 0.8 + i * 0.18 });
      for (const star of [...used.get(t)!].slice(0, 2)) tie(star, t, start + 1.3 + i * 0.18);
    });
    groups.forEach((g, i) =>
      add({ id: g.id, name: g.name, tone: "suspect", position: placeAbove(i, groups.length, "group"), lit: start + 2.6 + i * 0.5 }),
    );
    const above = [...methods, ...groups.map((g) => g.id)].map((id) => tale.byId.get(id)!.position);
    beat(`${sentence(many(groups.length, "known group"))} ${groups.length === 1 ? "works" : "work"} a little like this.`, {
      length: 7,
      focus: above,
      turn: -0.1,
      tilt: 0.12,
    });

    // 4. The checks, each one a real question the investigator asked
    const questions = new Map(of("check").map((c) => [c.number, c]));
    const compared = new Set<string>(); // a model that stops halfway can ask the same twice
    let looked = 0;
    const checks: { ask: string; result: Checked; group?: Theory; report?: boolean }[] = [];
    const nameIn = (id: string, names: Record<string, string>) => names[id] ?? groups.find((g) => g.names[id])?.names[id] ?? id;
    for (const result of of("checked")) {
      const check = questions.get(result.number);
      const group = groups.find((g) => check?.tool === "compare_group" && check.about[0] === g.id);
      if (group && compared.size < MAX_COMPARISONS && !compared.has(group.id)) {
        compared.add(group.id);
        checks.push({ ask: "", result, group });
      } else if (check?.tool.startsWith("search_") && result.sources.length && looked < 2 && looked++ >= 0)
        checks.push({
          ask: check.question.replace(/(?:the method )?(T\d{4}(?:\.\d{3})?)/g, (_, id) => `“${nameIn(id, result.names)}”`),
          result,
          report: check.tool === "search_reports",
        });
    }
    if (checks.length) chapter("The checks");
    for (const { ask, result, group, report } of checks) {
      if (group) {
        const total = group.shared.length + group.unmatched.length;
        const from = tale.length + 0.7;
        const own = methods.filter((t) => group.shared.includes(t));
        own.forEach((t, i) => tie(group.id, t, from + i * 0.22));
        const focus = [group.id, ...own].map((id) => tale.byId.get(id)!.position);
        beat(`${group.name} is known for ${count(group.shared.length)} of these ${count(total)} methods. That proves little.`, {
          focus,
          turn: -0.15 + compared.size * 0.05,
          tilt: 0.16,
        });
      } else {
        const page = tale.sources.get(result.sources[0]);
        const site = page?.publisher.replace(/^www\./, "");
        const found = !site ? "" : report ? ` ${site} describes something similar.` : ` I read what ${site} says.`;
        beat(`${ask}${found}`, { proof: result.sources.slice(0, 1), focus: above, turn: 0.1, tilt: 0.2 });
      }
    }

    // 5. The doubt
    if (reached.has("report")) {
      chapter("The doubt");
      const fits = tale.verdicts.find((v) => v.verdict === "fits");
      const best = groups.find((g) => g.id === fits?.id);
      const from = tale.length + 1.2;
      groups.forEach((g, i) => {
        if (g.id === best?.id) return;
        const star = tale.byId.get(g.id)!;
        star.out = from + i * 0.7;
        for (const link of tale.links) if (link.from === g.id) link.out = star.out;
      });
      const reason = tale.verdicts.find((v) => v.verdict === "rejected" && v.reason.length < 110)?.reason;
      beat(
        best
          ? `The others fall away. ${best.name} fits best, but similar methods do not prove who it was.`
          : reason ?? "None of them stands out, so I will not name anyone.",
        { focus: above, turn: 0, tilt: 0.14 },
      );
      if (!best && reason) beat("None of them stands out, so I will not name anyone.", { focus: above, turn: 0.12, tilt: 0.2 });
      for (const id of [...methods, ...groups.map((g) => g.id)]) {
        const star = tale.byId.get(id)!;
        star.out = Math.min(star.out, tale.length);
      }
      for (const link of tale.links)
        if (tale.byId.get(link.to)!.tone === "method") link.out = Math.min(link.out, tale.length);
    }
  }
  if (!finished) return tale;

  // 6. What happened: every line passed the proof check, and its proof stands beside it
  const facts = tale.claims.filter((c) => c.section === "happened").slice(0, MAX_FACTS);
  if (facts.length && finished.answer !== "no-sign") {
    chapter("What happened");
    facts.forEach((fact, i) => {
      const star = fact.proof.map(starOf).find(Boolean);
      const near = tale.links
        .filter((l) => l.kind !== "tie" && (l.from === star?.id || l.to === star?.id))
        .flatMap((l) => [tale.byId.get(l.from)!, tale.byId.get(l.to)!])
        .filter((s) => s.position[0] - star!.position[0] < 12);
      beat(sentence(fact.text), {
        length: readingTime(fact.text) + 1.2,
        proof: fact.proof,
        ...(star && { focus: [star, ...near].map((s) => s.position) }),
        turn: Math.sin(i * 1.9) * 0.4,
        tilt: 0.2 + (i % 3) * 0.07,
      });
    });
  }

  // 7. The answer
  chapter("The answer");
  const last =
    finished.answer === "no-sign"
      ? "I found no sign that anyone got in. That is good news, not a guarantee."
      : `From ${scene.events.toLocaleString("en")} lines to one story. Now, here is what to do.`;
  beat(last, {
    length: 7,
    focus: tale.stars.length
      ? tale.stars.filter((s) => s.out === NEVER).map((s) => s.position)
      : cityEdge(scene),
    turn: 0.2,
    tilt: 0.42,
  });
  return tale;
}

export const beatAt = (tale: Tale, t: number): number =>
  Math.max(0, tale.beats.findLastIndex((b) => t >= b.start));

/** 0 before a moment, 1 after it, easing out in between. */
export function ease(t: number, from: number, length: number): number {
  const x = Math.min(1, Math.max(0, (t - from) / length));
  return 1 - Math.pow(1 - x, 3);
}

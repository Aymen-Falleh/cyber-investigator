import type { Scene } from "./messages";

/** The hidden character that makes text run backwards, and how a badly saved log shows it. */
const REVERSER = /(?:\u202e|\u00e2\u20ac\u00ae)/;

export const displayName = (text: string): string => text.replace(new RegExp(REVERSER, "g"), "");

/** What a person saw on screen when a file name contained the reversing character. */
export function seenAs(name: string): string | null {
  const at = name.search(REVERSER);
  if (at < 0) return null;
  const [before, after] = [name.slice(0, at), name.slice(at).replace(REVERSER, "")];
  return before + [...after].reverse().join("");
}

/** What to call a computer. A live case has the real name, a recording only an alias. */
export function computer(scene: Scene, place: number): string {
  if (scene.hosts.length && place >= scene.hosts.length) return "a computer that the log does not name";
  const name = scene.hosts[place] ?? "";
  if (!name || /^HOST-\d+$/.test(name)) return `computer ${place + 1}`;
  const address = /^[\d.]+$/.test(name) || name.includes(":");
  return address ? name : name.split(".")[0];
}

/** Replaced names such as HOST-4 say nothing to a reader, so number the computers instead. */
export const readable = (text: string, scene: Scene): string =>
  displayName(text).replace(/\bHOST-\d+\b/g, (alias) => {
    const place = scene.hosts.indexOf(alias);
    return place < 0 ? alias : computer(scene, place);
  });

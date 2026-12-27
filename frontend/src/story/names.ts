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

/** Replaced names such as HOST-4 say nothing to a reader, so number the computers instead. */
export const readable = (text: string, scene: Scene): string =>
  displayName(text).replace(/\bHOST-\d+\b/g, (alias) => {
    const place = scene.hosts.indexOf(alias);
    return place < 0 ? alias : `computer ${place + 1}`;
  });

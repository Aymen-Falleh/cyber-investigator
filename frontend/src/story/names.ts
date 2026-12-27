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

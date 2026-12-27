import { useSyncExternalStore } from "react";

/** The lines of a recorded case, read aloud once and stored. Made by demo/voice.py. */
export type Recording = { lines: Record<string, { file: string; seconds: number }> };

export const NO_VOICE: Recording = { lines: {} };

const KEY = "voice";
const EVENT = "voice-changed";
const listen = (changed: () => void) => {
  addEventListener(EVENT, changed);
  return () => removeEventListener(EVENT, changed);
};
const wanted = () => {
  try {
    return localStorage.getItem(KEY) === "on";
  } catch {
    return false; // storage can be blocked
  }
};

/** Whether the visitor asked for the voice. It is off until somebody turns it on. */
export function useVoice(): [boolean, () => void] {
  const on = useSyncExternalStore(listen, wanted, () => false);
  const change = () => {
    try {
      localStorage.setItem(KEY, on ? "off" : "on");
    } catch {
      return;
    }
    dispatchEvent(new Event(EVENT));
  };
  return [on, change];
}

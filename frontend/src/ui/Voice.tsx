"use client";
import { useEffect, useRef } from "react";
import { useClock } from "@/story/clock";
import { beatAt, type Tale } from "@/story/tale";
import type { Recording } from "@/story/voice";

const LEAD = 0.35; // the caption appears first, then the voice reads it

/** Reads the current line aloud. It follows the story's clock, so pausing and jumping just work. */
export function Voice({ tale, recording }: { tale: Tale; recording: Recording }) {
  const audio = useRef<HTMLAudioElement>(null);
  const playing = useClock((s) => s.playing);
  const index = useClock((s) => beatAt(tale, s.t));
  // Jumping back inside a line must also restart the voice, so time running backwards counts.
  const jumps = useClock((s) => s.jumps);
  const line = recording.lines[tale.beats[index].say];

  useEffect(() => {
    const player = audio.current;
    if (!player || !line || !playing) return;
    let timer = 0;
    const speak = () => {
      const at = useClock.getState().t - useClock.getState().tale!.beats[index].start - LEAD;
      if (at >= line.seconds) return;
      if (at < 0) {
        timer = window.setTimeout(speak, -at * 1000);
        return;
      }
      player.src = `/voice/${line.file}`;
      player.currentTime = at;
      // A browser may refuse sound until the page is clicked. The captions say it all anyway.
      player.play().catch(() => {});
    };
    speak();
    return () => {
      clearTimeout(timer);
      player.pause();
    };
  }, [index, line, playing, jumps]);

  return <audio ref={audio} preload="auto" />;
}

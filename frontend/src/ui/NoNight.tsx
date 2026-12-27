"use client";
import { useEffect } from "react";
import { useClock } from "@/story/clock";

/** Whether this browser can draw the map. Old graphics drivers and some company computers cannot. */
export function canDraw(): boolean {
  try {
    return !!document.createElement("canvas").getContext("webgl2");
  } catch {
    return false;
  }
}

/** Takes the place of the map. The story, its proof and the case file work without it. */
export function NoNight({ opening, lost }: { opening: boolean; lost: boolean }) {
  useEffect(() => {
    let last = performance.now();
    let frame = requestAnimationFrame(function tick(now) {
      // As on the map: a long pause, such as a hidden tab, must not make the story jump.
      useClock.getState().tick(Math.min((now - last) / 1000, 0.1));
      last = now;
      frame = requestAnimationFrame(tick);
    });
    return () => cancelAnimationFrame(frame);
  }, []);
  if (opening) return null;
  return (
    <p className="no-map">
      {lost ? (
        "The lights of the map could not be loaded. The story and the case file work without them."
      ) : (
        <>
          This browser cannot draw the 3D map. The story and the case file work without it. To see the map, turn on
          hardware acceleration in the browser settings, or open the page in another browser.
        </>
      )}
    </p>
  );
}

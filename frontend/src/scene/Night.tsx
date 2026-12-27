"use client";
import { PerformanceMonitor } from "@react-three/drei";
import { Canvas, useFrame } from "@react-three/fiber";
import { Bloom, EffectComposer, Vignette } from "@react-three/postprocessing";
import { type RefObject, useRef, useState } from "react";
import { useClock } from "@/story/clock";
import type { Points } from "@/story/messages";
import type { Tale } from "@/story/tale";
import { Camera } from "./Camera";
import { COLOURS } from "./colours";
import { Constellation } from "./Constellation";
import { Lights } from "./Lights";

function Ticker() {
  // A long pause, such as a hidden tab, must not make the story jump.
  useFrame((_, delta) => useClock.getState().tick(Math.min(delta, 0.1)), -1);
  return null;
}

export function Night({
  points,
  tale,
  still,
  opening,
  onLost,
}: {
  points: Points;
  tale: Tale;
  still: boolean;
  opening: boolean;
  /** The graphics card gave up, for example when it ran out of memory. */
  onLost: () => void;
}) {
  const [quality, setQuality] = useState(1);
  const labels = useRef<HTMLDivElement>(null);
  return (
    <>
    <Canvas
      dpr={[0.75, 0.75 + quality * 0.75]}
      camera={{ fov: 42, near: 0.1, far: 220, position: [4, 46, 44] }}
      gl={{ antialias: false, powerPreference: "high-performance" }}
      onPointerMissed={() => useClock.getState().select(null)}
      aria-hidden
      onCreated={({ gl }) => gl.domElement.addEventListener("webglcontextlost", () => gl.domElement.isConnected && onLost())}
    >
      <color attach="background" args={[COLOURS.night]} />
      <PerformanceMonitor
        onDecline={() => setQuality((q) => Math.max(0, q - 0.34))}
        flipflops={3}
        onFallback={() => setQuality(0)}
      />
      <Ticker />
      <Camera tale={tale} still={still} opening={opening} />
      <Lights points={points} still={still} />
      <Constellation tale={tale} still={still} labels={labels as RefObject<HTMLDivElement>} />
      <EffectComposer multisampling={quality > 0.6 ? 4 : 0}>
        <Bloom mipmapBlur intensity={0.85} luminanceThreshold={0.62} luminanceSmoothing={0.2} levels={5} />
        <Vignette offset={0.22} darkness={0.72} />
      </EffectComposer>
    </Canvas>
    <div className="labels" ref={labels} />
    </>
  );
}

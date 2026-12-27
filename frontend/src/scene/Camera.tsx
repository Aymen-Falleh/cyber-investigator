"use client";
import { OrbitControls } from "@react-three/drei";
import { useFrame, useThree } from "@react-three/fiber";
import { useRef } from "react";
import * as THREE from "three";
import type { OrbitControls as Controls } from "three-stdlib";
import { chapterAt, CHAPTERS } from "@/story/chapters";
import { useClock } from "@/story/clock";

const MOVE = 3.4; // seconds to travel between two shots
const a = new THREE.Vector3();
const b = new THREE.Vector3();
const smooth = (x: number) => x * x * x * (x * (x * 6 - 15) + 10);

/** Camera position for a moment in the story. Depends on time only. */
export function shotAt(t: number, still: boolean, narrow: boolean) {
  const i = chapterAt(t);
  const now = CHAPTERS[i];
  const before = CHAPTERS[Math.max(0, i - 1)];
  const k = still ? 1 : smooth(Math.min(1, (t - now.start) / MOVE));
  const from = new THREE.Vector3(...before.shot.from).lerp(a.set(...now.shot.from), k);
  const look = new THREE.Vector3(...before.shot.look).lerp(b.set(...now.shot.look), k);
  if (!still) {
    const drift = t * 0.11;
    from.x += Math.sin(drift) * 1.1;
    from.y += Math.sin(drift * 0.7) * 0.5;
    from.z += Math.cos(drift * 0.8) * 0.8;
  }
  // A tall, narrow screen sees less to the sides, so step back.
  if (narrow) from.sub(look).multiplyScalar(1.55).add(look);
  return { from, look };
}

export function Camera({ still }: { still: boolean }) {
  const controls = useRef<Controls>(null);
  const exploring = useClock((s) => s.exploring);
  const { camera, size } = useThree();
  useFrame(() => {
    const { t, exploring } = useClock.getState();
    if (exploring) return;
    const { from, look } = shotAt(t, still, size.width / size.height < 0.9);
    camera.position.copy(from);
    camera.lookAt(look);
    controls.current?.target.copy(look);
  });
  return (
    <OrbitControls
      ref={controls}
      enabled={exploring}
      enableDamping
      maxPolarAngle={Math.PI * 0.49}
      minDistance={3}
      maxDistance={80}
    />
  );
}

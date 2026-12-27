"use client";
import { OrbitControls } from "@react-three/drei";
import { useFrame, useThree } from "@react-three/fiber";
import { useMemo, useRef } from "react";
import * as THREE from "three";
import type { OrbitControls as Controls } from "three-stdlib";
import { useClock } from "@/story/clock";
import type { Vec3 } from "@/story/place";
import { frame, type Shot } from "@/story/shot";
import { beatAt, type Tale } from "@/story/tale";

const smooth = (x: number) => x * x * x * (x * (x * 6 - 15) + 10);
/** The first city from close by, for the first screen. */
const CLOSE: Vec3[] = [[-11, 0, 0], [11, 0, 0], [0, 0, -10], [0, 0, 10]];
const a = new THREE.Vector3();
const b = new THREE.Vector3();

export function Camera({ tale, still, opening }: { tale: Tale; still: boolean; opening: boolean }) {
  const controls = useRef<Controls>(null);
  const exploring = useClock((s) => s.exploring);
  const { size, camera } = useThree();
  const aspect = size.width / size.height;
  const fov = (camera as THREE.PerspectiveCamera).fov;
  const shots = useMemo<Shot[]>(
    () =>
      tale.beats.map((b) => {
        const focus = b.map && aspect < 0.9 ? CLOSE : b.focus;
        return frame({ ...b, focus, beside: b.proof.length ? "right" : undefined }, fov, aspect);
      }),
    [tale, fov, aspect],
  );
  // The first screen has its title on the left, so the cities start further right.
  const start = useMemo(() => frame({ focus: CLOSE, turn: 0.3, tilt: 0.4, beside: "left" }, fov, aspect), [fov, aspect]);
  useFrame(({ camera, clock }) => {
    const { t, exploring } = useClock.getState();
    if (exploring) return;
    const i = Math.min(beatAt(tale, t), shots.length - 1);
    const beat = tale.beats[i];
    const now = opening ? start : shots[i];
    const before = i ? shots[i - 1] : start;
    const drift = opening ? clock.elapsedTime : t;
    const k = still ? 1 : smooth(Math.min(1, (t - beat.start) / Math.min(3.2, beat.length * 0.6)));
    const from = a.set(...before.from).lerp(b.set(...now.from), k);
    if (!still) {
      // A slow drift, as if seen from an aircraft.
      from.x += Math.sin(drift * 0.11) * 0.9;
      from.y += Math.sin(drift * 0.077) * 0.4;
      from.z += Math.cos(drift * 0.088) * 0.7;
    }
    camera.position.copy(from);
    const look = a.set(...before.look).lerp(b.set(...now.look), k);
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
      maxDistance={90}
    />
  );
}

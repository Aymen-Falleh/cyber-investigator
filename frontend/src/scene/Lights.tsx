"use client";
import { useFrame } from "@react-three/fiber";
import { useMemo, useRef } from "react";
import * as THREE from "three";
import { useClock } from "@/story/clock";
import type { Points } from "@/story/messages";
import { noise, placePoints } from "@/story/place";
import { ease } from "@/story/tale";
import { COLOURS } from "./colours";

const vertex = /* glsl */ `
  attribute float level;
  attribute float seed;
  attribute float moment;
  uniform float uSink, uWake, uBeat, uPixel, uFade, uSize;
  uniform vec3 uPlain, uLamp, uClue, uSerious;
  varying vec3 vColour;
  varying float vAlpha;
  void main() {
    vec3 p = position;
    float flagged = step(0.5, level);
    float serious = step(1.5, level);
    // Ordinary lights go out street by street instead of all together.
    float gone = smoothstep(seed * 0.7, seed * 0.7 + 0.3, uSink) * (1.0 - flagged);
    p.y -= gone * (1.5 + seed * 3.0);
    float beat = pow(0.5 + 0.5 * sin(uBeat * 2.6 - moment * 18.0), 6.0);
    p.y += flagged * uWake * (0.25 + serious * 0.55 + seed * 0.35);
    vec4 view = modelViewMatrix * vec4(p, 1.0);
    float bright = pow(seed, 6.0);
    float size = mix(0.85 + seed * 0.5 + bright * 1.6, 2.3 + serious * 1.9 + beat * 1.3, flagged * uWake);
    gl_PointSize = clamp(size * uSize * uPixel * 62.0 / -view.z, 1.7, 26.0 * uPixel);
    gl_Position = projectionMatrix * view;
    vec3 plain = mix(uPlain, uLamp, step(0.45, seed));
    vColour = mix(plain, mix(uClue, uSerious, serious), flagged * uWake);
    float near = smoothstep(120.0, 30.0, -view.z);
    vAlpha = mix((0.5 + bright * 0.5) * (1.0 - gone * 0.94), 0.72 + 0.28 * beat, flagged * uWake) * near * uFade;
  }
`;
const fragment = /* glsl */ `
  varying vec3 vColour;
  varying float vAlpha;
  void main() {
    float d = length(gl_PointCoord - 0.5) * 2.0;
    float glow = exp(-d * d * 4.0);
    if (d > 1.0) discard;
    gl_FragColor = vec4(vColour * (0.6 + glow), glow * vAlpha);
  }
`;

export function Lights({ points, still }: { points: Points; still: boolean }) {
  const material = useRef<THREE.ShaderMaterial>(null);
  const geometry = useMemo(() => {
    const g = new THREE.BufferGeometry();
    g.setAttribute("position", new THREE.BufferAttribute(points.places ?? placePoints(points), 3));
    g.setAttribute("level", new THREE.BufferAttribute(Float32Array.from(points.level), 1));
    g.setAttribute("moment", new THREE.BufferAttribute(points.time, 1));
    const seeds = new Float32Array(points.count);
    for (let i = 0; i < seeds.length; i++) seeds[i] = noise(i + 0.5);
    g.setAttribute("seed", new THREE.BufferAttribute(seeds, 1));
    return g;
  }, [points]);
  const uniforms = useMemo(
    () => ({
      uSink: { value: 0 },
      uWake: { value: 0 },
      uBeat: { value: 0 },
      uFade: { value: 0 },
      uPixel: { value: 1 },
      uSize: { value: 1 },
      uPlain: { value: new THREE.Color(COLOURS.moon) },
      uLamp: { value: new THREE.Color(COLOURS.lamp) },
      uClue: { value: new THREE.Color(COLOURS.clue) },
      uSerious: { value: new THREE.Color(COLOURS.serious) },
    }),
    [],
  );

  useFrame(({ clock, gl }) => {
    const u = material.current?.uniforms;
    if (!u) return;
    const { t, exploring, tale } = useClock.getState();
    const sink = tale?.sink ?? Infinity;
    u.uFade.value = 0.7 + 0.3 * ease(t, 0, 2.5);
    u.uSink.value = Math.min(1, Math.max(0, (t - sink) / 4.5));
    u.uWake.value = ease(t, sink + 1.1, 3);
    u.uBeat.value = still ? 0 : exploring ? clock.elapsedTime : t;
    u.uPixel.value = gl.getPixelRatio();
    // A small log has few lights, so each one is larger.
    u.uSize.value = Math.min(3, Math.max(1, (30_000 / points.count) ** 0.28));
  });

  return (
    <points geometry={geometry} frustumCulled={false}>
      <shaderMaterial
        ref={material}
        uniforms={uniforms}
        vertexShader={vertex}
        fragmentShader={fragment}
        transparent
        depthWrite={false}
        blending={THREE.AdditiveBlending}
      />
    </points>
  );
}

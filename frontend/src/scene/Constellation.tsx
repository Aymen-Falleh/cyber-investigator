"use client";
import { Html } from "@react-three/drei";
import { useFrame } from "@react-three/fiber";
import { useMemo, useRef } from "react";
import * as THREE from "three";
import { chapterAt, CHAPTERS, ease, litAt } from "@/story/chapters";
import { useClock } from "@/story/clock";
import type { Link, Sky, Star } from "@/story/layout";
import { displayName } from "@/story/names";
import { COLOURS } from "./colours";

const TRAVEL = 0.9; // seconds a packet needs to cross a link

const threadVertex = /* glsl */ `
  varying float vAlong;
  void main() {
    vAlong = uv.x;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;
const threadFragment = /* glsl */ `
  uniform float uHead, uBeat, uLive;
  uniform vec3 uColour, uHot;
  varying float vAlong;
  void main() {
    if (vAlong > uHead) discard;
    // First the discovery, then small packets keep travelling along known links.
    float front = exp(-pow((uHead - vAlong) * 9.0, 2.0)) * step(uHead, 0.999);
    float packet = exp(-pow((fract(uBeat) - vAlong) * 14.0, 2.0)) * uLive;
    float light = 0.30 + front * 2.6 + packet * 1.5;
    gl_FragColor = vec4(mix(uColour, uHot, clamp(front + packet, 0.0, 1.0)) * light, 1.0);
  }
`;

const gemVertex = /* glsl */ `
  varying vec3 vView;
  void main() {
    vec4 view = modelViewMatrix * vec4(position, 1.0);
    vView = view.xyz;
    gl_Position = projectionMatrix * view;
  }
`;
const gemFragment = /* glsl */ `
  uniform vec3 uColour;
  uniform float uHeart;
  varying vec3 vView;
  void main() {
    // One flat normal per facet, so the shape reads as cut glass lit from inside.
    vec3 n = normalize(cross(dFdx(vView), dFdy(vView)));
    float facing = abs(dot(n, normalize(vView)));
    float key = max(0.0, dot(n, normalize(vec3(0.5, 0.8, 0.4))));
    float light = 0.16 + key * 0.75 + pow(1.0 - facing, 2.0) * 0.9 + uHeart * 0.55;
    gl_FragColor = vec4(uColour * light, 1.0);
  }
`;

function Thread({ link, sky, still }: { link: Link; sky: Sky; still: boolean }) {
  const material = useRef<THREE.ShaderMaterial>(null);
  const from = sky.byId.get(link.from)!;
  const to = sky.byId.get(link.to)!;
  const lit = litAt(to, sky);
  const travel = link.jump ? 4.2 : TRAVEL;
  const geometry = useMemo(() => {
    const a = new THREE.Vector3(...from.position);
    const b = new THREE.Vector3(...to.position);
    const middle = a.clone().lerp(b, 0.5);
    middle.y += link.jump ? 9 : a.distanceTo(b) * 0.12;
    const curve = new THREE.QuadraticBezierCurve3(a, middle, b);
    return new THREE.TubeGeometry(curve, link.jump ? 72 : 18, link.jump ? 0.045 : 0.022, 6);
  }, [from, to, link.jump]);
  const uniforms = useMemo(
    () => ({
      uHead: { value: 0 },
      uBeat: { value: 0 },
      uLive: { value: 0 },
      uColour: { value: new THREE.Color(link.jump ? COLOURS.serious : COLOURS.clue) },
      uHot: { value: new THREE.Color(COLOURS.paper) },
    }),
    [link.jump],
  );
  useFrame(({ clock }) => {
    const u = material.current?.uniforms;
    if (!u) return;
    const { t, exploring } = useClock.getState();
    const head = Math.min(1, Math.max(0, (t - (lit - travel)) / travel));
    u.uHead.value = head;
    u.uLive.value = still || head < 1 ? 0 : 1;
    u.uBeat.value = (exploring ? clock.elapsedTime : t) * 0.42 + link.order * 0.37;
  });
  return (
    <mesh geometry={geometry} frustumCulled={false}>
      <shaderMaterial
        ref={material}
        uniforms={uniforms}
        vertexShader={threadVertex}
        fragmentShader={threadFragment}
        toneMapped={false}
      />
    </mesh>
  );
}

const shapes = {
  // Shape carries meaning too, so colour is never the only signal.
  start: new THREE.OctahedronGeometry(0.5),
  alert: new THREE.OctahedronGeometry(0.3),
  quiet: new THREE.IcosahedronGeometry(0.15, 2),
};

function StarMark({ star, sky, still }: { star: Star; sky: Sky; still: boolean }) {
  const body = useRef<THREE.Mesh>(null);
  const halo = useRef<THREE.Mesh>(null);
  const label = useRef<HTMLButtonElement>(null);
  const gem = useMemo(
    () => ({ uColour: { value: new THREE.Color() }, uHeart: { value: 0 } }),
    [],
  );
  const lit = litAt(star, sky);
  // The same tool run three times in a row needs its name only once.
  const repeat = sky.stars[star.order - 1]?.name === star.name;
  const shape = star.order === 0 ? "start" : star.flagged ? "alert" : "quiet";
  const colour = shape === "quiet" ? COLOURS.lamp : shape === "alert" ? COLOURS.clue : COLOURS.serious;

  useFrame(({ clock, camera }) => {
    if (!body.current || !halo.current) return;
    const { t, exploring, selected } = useClock.getState();
    const on = ease(t, lit, 0.7);
    const since = Math.max(0, t - lit);
    const now = exploring ? clock.elapsedTime : t;
    // Two quick beats and a rest, like a heart.
    const phase = (now * 0.9 + star.order * 0.13) % 1;
    const heart = still
      ? 0
      : Math.exp(-Math.pow((phase - 0.12) * 14, 2)) + 0.6 * Math.exp(-Math.pow((phase - 0.32) * 14, 2));
    const strength = shape === "quiet" ? 0.12 : 0.26;
    const uniforms = (body.current.material as THREE.ShaderMaterial).uniforms;
    uniforms.uHeart.value = heart + (since > 0 ? Math.exp(-since * 2.2) * 2 : 0);
    uniforms.uColour.value.set(colour);
    body.current.visible = on > 0.001;
    body.current.scale.setScalar(on * (1 + heart * strength) * (selected === star.id ? 1.5 : 1));
    body.current.rotation.y = still ? 0.6 : now * 0.35 + star.order;
    const arrival = since > 0 && since < 1.4 ? since / 1.4 : 1;
    halo.current.visible = arrival < 1 && !still;
    halo.current.scale.setScalar(0.3 + arrival * 2.2);
    halo.current.quaternion.copy(camera.quaternion);
    (halo.current.material as THREE.MeshBasicMaterial).opacity = (1 - arrival) * 0.7;
    if (label.current) {
      const chapter = CHAPTERS[chapterAt(t)];
      const proof = chapter.proof?.(sky)?.id === star.id;
      const show = on > 0.5 && (exploring || proof || (since < 2.2 && star.order !== 0 && !repeat));
      label.current.dataset.on = String(show || selected === star.id);
      label.current.tabIndex = show && exploring ? 0 : -1;
    }
  });

  return (
    <group position={star.position}>
      <mesh
        ref={body}
        geometry={shapes[shape]}
        visible={false}
        onClick={(e) => {
          e.stopPropagation();
          useClock.getState().explore(true);
          useClock.getState().select(star.id);
        }}
      >
        <shaderMaterial
          uniforms={gem}
          vertexShader={gemVertex}
          fragmentShader={gemFragment}
          toneMapped={false}
        />
      </mesh>
      <mesh ref={halo} visible={false}>
        <ringGeometry args={[0.46, 0.5, 48]} />
        <meshBasicMaterial color={colour} transparent depthWrite={false} toneMapped={false} />
      </mesh>
      <Html position={[0.34, 0.2, 0]} zIndexRange={[5, 0]} style={{ pointerEvents: "none" }}>
        <button
          ref={label}
          type="button"
          className="star-label"
          data-on="false"
          tabIndex={-1}
          onClick={() => {
            useClock.getState().explore(true);
            useClock.getState().select(star.id);
          }}
        >
          {displayName(star.name)}
        </button>
      </Html>
    </group>
  );
}


export function Constellation({ sky, still }: { sky: Sky; still: boolean }) {
  return (
    <>
      {sky.links.map((link) => (
        <Thread key={`${link.from}-${link.to}`} link={link} sky={sky} still={still} />
      ))}
      {sky.stars.map((star) => (
        <StarMark key={star.id} star={star} sky={sky} still={still} />
      ))}
    </>
  );
}

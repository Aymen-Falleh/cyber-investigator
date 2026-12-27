"use client";
import { Html } from "@react-three/drei";
import { useFrame } from "@react-three/fiber";
import { type RefObject, useEffect, useMemo, useRef } from "react";
import * as THREE from "three";
import { useClock } from "@/story/clock";
import { displayName } from "@/story/names";
import { beatAt, ease, type Link, type Star, type Tale } from "@/story/tale";
import { COLOURS } from "./colours";
import { type Shift, tidy } from "./tidy";

const TRAVEL = { step: 0.9, tie: 1.1, jump: 3.2 }; // seconds a packet needs to cross a link
const GONE = 0.14; // how much light is left in something that no longer matters

/** Where the names are written. One fixed place: moving a label would break it. */
type Labels = RefObject<HTMLDivElement>;

const shorten = (name: string) => (name.length > 34 ? `${name.slice(0, 32).trimEnd()}…` : name);

/** Which part of the light remains, after a star or a link has stepped back. */
const remains = (t: number, out: number) => 1 - (1 - GONE) * ease(t, out, 1.6);

const threadVertex = /* glsl */ `
  uniform float uRadius;
  varying float vAlong;
  void main() {
    vAlong = uv.x;
    // Far away a link would be thinner than a pixel and break into dashes, so it keeps a smallest width.
    float far = -(modelViewMatrix * vec4(position, 1.0)).z;
    vec3 p = position + normal * max(0.0, far * 0.00075 - uRadius);
    gl_Position = projectionMatrix * modelViewMatrix * vec4(p, 1.0);
  }
`;
const threadFragment = /* glsl */ `
  uniform float uHead, uBeat, uLive, uStay;
  uniform vec3 uColour, uHot;
  varying float vAlong;
  void main() {
    if (vAlong > uHead) discard;
    // First the discovery, then small packets keep travelling along known links.
    float front = exp(-pow((uHead - vAlong) * 9.0, 2.0)) * step(uHead, 0.999);
    float packet = exp(-pow((fract(uBeat) - vAlong) * 14.0, 2.0)) * uLive;
    float light = 0.30 + front * 2.6 + packet * 1.5;
    gl_FragColor = vec4(mix(uColour, uHot, clamp(front + packet, 0.0, 1.0)) * light * uStay, 1.0);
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
  uniform float uHeart, uStay;
  varying vec3 vView;
  void main() {
    // One flat normal per facet, so the shape reads as cut glass lit from inside.
    vec3 n = normalize(cross(dFdx(vView), dFdy(vView)));
    float facing = abs(dot(n, normalize(vView)));
    float key = max(0.0, dot(n, normalize(vec3(0.5, 0.8, 0.4))));
    float light = 0.16 + key * 0.75 + pow(1.0 - facing, 2.0) * 0.9 + uHeart * 0.55;
    gl_FragColor = vec4(uColour * light * uStay, 1.0);
  }
`;

function Thread({ link, order, tale, still }: { link: Link; order: number; tale: Tale; still: boolean }) {
  const mesh = useRef<THREE.Mesh>(null);
  const material = useRef<THREE.ShaderMaterial>(null);
  const from = tale.byId.get(link.from)!;
  const to = tale.byId.get(link.to)!;
  const jump = link.kind === "jump";
  const travel = TRAVEL[link.kind];
  const radius = jump ? 0.026 : link.kind === "tie" ? 0.01 : 0.017;
  // By number: a live case makes new stars with every message, but at the same places.
  const [ax, ay, az] = from.position;
  const [bx, by, bz] = to.position;
  const geometry = useMemo(() => {
    const a = new THREE.Vector3(ax, ay, az);
    const b = new THREE.Vector3(bx, by, bz);
    const middle = a.clone().lerp(b, 0.5);
    middle.y += jump ? 9 : a.distanceTo(b) * 0.12;
    const curve = new THREE.QuadraticBezierCurve3(a, middle, b);
    return new THREE.TubeGeometry(curve, jump ? 72 : 24, radius, 6);
  }, [ax, ay, az, bx, by, bz, jump, radius]);
  useEffect(() => () => geometry.dispose(), [geometry]);
  const uniforms = useMemo(
    () => ({
      uHead: { value: 0 },
      uBeat: { value: 0 },
      uLive: { value: 0 },
      uStay: { value: 1 },
      uRadius: { value: radius },
      uColour: { value: new THREE.Color(jump ? COLOURS.serious : link.kind === "tie" ? COLOURS.moon : COLOURS.clue) },
      uHot: { value: new THREE.Color(COLOURS.paper) },
    }),
    [jump, radius, link.kind],
  );
  useFrame(({ clock }) => {
    const u = material.current?.uniforms;
    if (!u) return;
    const { t, exploring } = useClock.getState();
    const head = Math.min(1, Math.max(0, (t - (link.lit - travel)) / travel));
    u.uHead.value = head;
    u.uLive.value = still || head < 1 || t > link.out ? 0 : 1;
    // Links that no longer matter go dark. An old jump stays, but steps back.
    const old = jump && !exploring ? 1 - 0.65 * ease(t, link.lit + 5, 2) : 1;
    u.uStay.value = (1 - ease(t, link.out, 1.6)) * old;
    if (mesh.current) mesh.current.visible = head > 0 && u.uStay.value > 0.02;
    u.uBeat.value = (exploring ? clock.elapsedTime : t) * 0.42 + order * 0.37;
  });
  return (
    <mesh ref={mesh} geometry={geometry} frustumCulled={false}>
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
  method: new THREE.CylinderGeometry(0.26, 0.26, 0.12, 6),
  suspect: new THREE.IcosahedronGeometry(0.62, 0),
};
const colours = {
  start: COLOURS.serious,
  alert: COLOURS.clue,
  quiet: COLOURS.lamp,
  method: COLOURS.moon,
  suspect: COLOURS.paper,
};

function StarMark({ star, tale, still, labels }: { star: Star; tale: Tale; still: boolean; labels: Labels }) {
  const body = useRef<THREE.Mesh>(null);
  const halo = useRef<THREE.Mesh>(null);
  const label = useRef<HTMLButtonElement>(null);
  const gem = useMemo(() => ({ uColour: { value: new THREE.Color() }, uHeart: { value: 0 }, uStay: { value: 1 } }), []);
  // The same tool run three times in a row needs its name only once.
  const repeat = tale.stars[star.order - 1]?.name === star.name;
  const colour = colours[star.tone];
  const high = star.tone === "method" || star.tone === "suspect";

  useFrame(({ clock, camera }) => {
    if (!body.current || !halo.current) return;
    const { t, exploring, selected } = useClock.getState();
    const beat = tale.beats[beatAt(tale, t)];
    const proven = !exploring && beat?.proof.some((p) => p === star.id || tale.clues.get(p)?.process === star.id);
    const on = ease(t, star.lit, 0.7);
    const since = Math.max(0, t - star.lit);
    const now = exploring ? clock.elapsedTime : t;
    // Two quick beats and a rest, like a heart.
    const phase = (now * 0.9 + star.order * 0.13) % 1;
    const heart = still
      ? 0
      : Math.exp(-Math.pow((phase - 0.12) * 14, 2)) + 0.6 * Math.exp(-Math.pow((phase - 0.32) * 14, 2));
    const strength = star.tone === "quiet" || high ? 0.1 : 0.26;
    const uniforms = (body.current.material as THREE.ShaderMaterial).uniforms;
    uniforms.uHeart.value = heart + (since > 0 ? Math.exp(-since * 2.2) * 2 : 0);
    const stay = remains(t, star.out);
    uniforms.uStay.value = stay;
    uniforms.uColour.value.set(colour);
    body.current.visible = on > 0.001;
    body.current.scale.setScalar(on * (1 + heart * strength * stay) * (selected === star.id || proven ? 1.5 : 1));
    body.current.rotation.y = still ? 0.6 : now * 0.35 + star.order;
    const arrival = since > 0 && since < 1.4 ? since / 1.4 : 1;
    halo.current.visible = arrival < 1 && !still;
    halo.current.scale.setScalar(0.3 + arrival * 2.2);
    halo.current.quaternion.copy(camera.quaternion);
    (halo.current.material as THREE.MeshBasicMaterial).opacity = (1 - arrival) * 0.7;
    if (label.current) {
      const fresh = since < 1.5 && star.order !== 0 && !repeat;
      const show = on > 0.5 && (exploring ? stay > 0.5 || !high : proven || (high ? t < star.out + 0.8 : fresh));
      label.current.dataset.on = String(show || selected === star.id);
      label.current.dataset.proven = String(proven);
      label.current.tabIndex = show && exploring ? 0 : -1;
    }
  });

  return (
    <group position={star.position}>
      <mesh
        ref={body}
        geometry={shapes[star.tone]}
        visible={false}
        onClick={(e) => {
          e.stopPropagation();
          useClock.getState().explore(true);
          useClock.getState().select(star.id);
        }}
      >
        <shaderMaterial uniforms={gem} vertexShader={gemVertex} fragmentShader={gemFragment} toneMapped={false} />
      </mesh>
      <mesh ref={halo} visible={false}>
        <ringGeometry args={[0.46, 0.5, 48]} />
        <meshBasicMaterial color={colour} transparent depthWrite={false} toneMapped={false} />
      </mesh>
      <Html
        portal={labels}
        position={star.tone === "suspect" ? [0.85, 0.35, 0] : [0.34, 0.2, 0]}
        zIndexRange={[5, 0]}
        style={{ pointerEvents: "none" }}
      >
        <button
          ref={label}
          type="button"
          className="star-label"
          data-tone={star.tone}
          data-star={star.id}
          data-on="false"
          tabIndex={-1}
          onClick={() => {
            useClock.getState().explore(true);
            useClock.getState().select(star.id);
          }}
        >
          {shorten(displayName(star.name))}
        </button>
      </Html>
    </group>
  );
}

/** Keeps the names readable. Runs a few times a second, because it has to measure them. */
function Tidy({ labels }: { labels: Labels }) {
  const frames = useRef(0);
  const last = useRef(new WeakMap<HTMLElement, Shift>());
  useFrame(() => {
    if (frames.current++ % 8 || !labels.current) return;
    const { selected } = useClock.getState();
    const shown = [...labels.current.querySelectorAll<HTMLElement>('.star-label[data-on="true"]')];
    const weight = (e: HTMLElement) => (e.dataset.star === selected ? 0 : e.dataset.proven === "true" ? 1 : 2);
    shown.sort((a, b) => weight(a) - weight(b));
    // The parent is measured: it stays at the star, wherever its name has moved to.
    const names = shown.map((e) => ({
      box: e.parentElement!.getBoundingClientRect(),
      last: last.current.get(e) ?? null,
    }));
    tidy(names, labels.current.clientWidth).forEach((shift, i) => {
      const e = shown[i];
      e.dataset.crowded = String(!shift);
      if (!shift) return;
      last.current.set(e, shift);
      e.style.translate = `${shift.x}px ${shift.y}px`;
    });
  });
  return null;
}

export function Constellation({ tale, still, labels }: { tale: Tale; still: boolean; labels: Labels }) {
  return (
    <>
      <Tidy labels={labels} />
      {tale.links.map((link, i) => (
        <Thread key={`${link.from}-${link.to}`} link={link} order={i} tale={tale} still={still} />
      ))}
      {tale.stars.map((star) => (
        <StarMark key={star.id} star={star} tale={tale} still={still} labels={labels} />
      ))}
    </>
  );
}

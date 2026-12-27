import type { Vec3 } from "./place";

/** `beside` keeps a part of the screen free: a proof card on the right, or a title on the left. */
export type View = { focus: Vec3[]; turn: number; tilt: number; beside?: "right" | "left" };
export type Shot = { from: Vec3; look: Vec3 };

const dot = (a: Vec3, b: Vec3) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const NEAREST = 9;

/**
 * Put the camera where every point in focus is visible, on any screen shape, and leave room for
 * the caption below and for whatever stands beside the picture.
 */
export function frame({ focus, turn, tilt, beside }: View, fov: number, aspect: number): Shot {
  const away: Vec3 = [
    Math.sin(turn) * Math.cos(tilt),
    Math.sin(tilt),
    Math.cos(turn) * Math.cos(tilt),
  ];
  const right: Vec3 = [Math.cos(turn), 0, -Math.sin(turn)];
  const up: Vec3 = [-Math.sin(turn) * Math.sin(tilt), Math.cos(tilt), -Math.cos(turn) * Math.sin(tilt)];
  const range = (axis: Vec3) => {
    const values = focus.map((p) => dot(p, axis));
    return [Math.min(...values), Math.max(...values)];
  };
  const [x, y, z] = [range(right), range(up), range(away)];
  const wide = aspect > 0.9;
  const tall = Math.tan((fov * Math.PI) / 360);
  const roomX = tall * aspect * (beside && wide ? 0.56 : 0.84);
  const roomY = tall * (wide ? 0.62 : 0.46);
  const far = Math.max(
    NEAREST,
    ((x[1] - x[0]) / 2 + 1) / roomX + (z[1] - z[0]) / 2,
    ((y[1] - y[0]) / 2 + 1) / roomY + (z[1] - z[0]) / 2,
  );
  // Look beside and below the middle, which moves the subject to the free part of the screen.
  const cx = (x[0] + x[1]) / 2 + (beside && wide ? far * tall * aspect * (beside === "right" ? 0.26 : -0.3) : 0);
  const cy = (y[0] + y[1]) / 2 - far * tall * (wide ? 0.24 : beside === "right" ? -0.02 : beside === "left" ? 0.55 : 0.14);
  const cz = (z[0] + z[1]) / 2;
  const at = (i: 0 | 1 | 2) => right[i] * cx + up[i] * cy + away[i] * cz;
  const look: Vec3 = [at(0), at(1), at(2)];
  return {
    look,
    from: [look[0] + away[0] * far, Math.max(1.2, look[1] + away[1] * far), look[2] + away[2] * far],
  };
}

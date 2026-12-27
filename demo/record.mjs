/**
 * Films the real app, one frame at a time.
 *
 *   node demo/record.mjs OUT.mp4 [--fps 30] [--only 2,3] [--url http://127.0.0.1:8090/] [--stills FOLDER]
 *
 * The page gets a clock of its own: each picture moves it by exactly one frame, however long the
 * drawing takes. So the film is smooth on any computer. Needs Chrome, ffmpeg and a running app.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CASE, SHOTS } from "./shots.mjs";

const args = process.argv.slice(2);
const option = (name, or) => (args.includes(`--${name}`) ? args[args.indexOf(`--${name}`) + 1] : or);
const out = args[0];
const fps = Number(option("fps", 60));
const url = option("url", "http://127.0.0.1:8090/");
const only = option("only", "").split(",").filter(Boolean).map(Number);
const stills = option("stills", "");
const chrome = process.env.CHROME ?? "google-chrome";
const [width, height, scale] = [1280, 720, 1.5]; // 1920 x 1080

/** Runs in the page before anything else. */
function takeOverTime() {
  let now = 0;
  let queue = new Map();
  let last = 0;
  performance.now = () => now;
  window.requestAnimationFrame = (call) => (queue.set(++last, call), last);
  window.cancelAnimationFrame = (id) => queue.delete(id);
  const seen = new WeakMap();
  window.film = {
    step(ms) {
      now += ms;
      const due = queue;
      queue = new Map();
      for (const call of due.values()) call(now);
      // Style changes run on the browser's own clock, so they are moved by hand.
      for (const a of document.getAnimations()) {
        if (!seen.has(a)) {
          seen.set(a, now);
          a.pause();
        }
        a.currentTime = now - seen.get(a);
        if (a.currentTime >= a.effect.getComputedTiming().endTime) a.finish();
      }
    },
    now: () => now,
  };
}

const wait = (ms) => new Promise((done) => setTimeout(done, ms));
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "film-"));
const port = 9400 + Math.floor(Math.random() * 400);
const browser = spawn(chrome, [
  "--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, "--no-first-run",
  "--enable-gpu", "--use-angle=gl-egl", "--ignore-gpu-blocklist", "--hide-scrollbars", "about:blank",
], { stdio: "ignore" }); // prettier-ignore
let page;
for (let i = 0; i < 60 && !page; i++) {
  await wait(250);
  page = await fetch(`http://127.0.0.1:${port}/json`)
    .then((r) => r.json())
    .then((tabs) => tabs.find((t) => t.type === "page"))
    .catch(() => undefined);
}
const socket = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((done) => (socket.onopen = done));
let id = 0;
const waiting = new Map();
socket.onmessage = ({ data }) => {
  const reply = JSON.parse(data);
  if (reply.method === "Runtime.exceptionThrown") console.error("PAGE:", reply.params.exceptionDetails.exception?.description);
  waiting.get(reply.id)?.(reply.result ?? reply.error);
  waiting.delete(reply.id);
};
const send = (method, params = {}) =>
  new Promise((done) => {
    waiting.set(++id, done);
    socket.send(JSON.stringify({ id, method, params }));
  });
const run = async (code) => {
  const { result, exceptionDetails } = await send("Runtime.evaluate", { expression: code, awaitPromise: true, returnByValue: true });
  if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? code);
  return result.value;
};

await send("Runtime.enable");
await send("Page.enable");
await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: false });
await send("Page.addScriptToEvaluateOnNewDocument", { source: `(${takeOverTime})()` });
await send("Page.navigate", { url });
/** Lets real time pass for loading, while the page's own clock moves on a little. */
const settle = async (seconds) => {
  for (let i = 0; i < seconds * 20; i++) {
    await run("film.step(16)");
    await wait(50);
  }
};
for (let i = 0; i < 100 && !(await run("!!(window.story?.getState().tale && document.querySelector('canvas'))")); i++) await settle(0.2);
await settle(2);
await run(fs.readFileSync(new URL("./stage.js", import.meta.url), "utf8"));

const film = spawn("ffmpeg", [
  "-y", "-loglevel", "error", "-f", "image2pipe", "-c:v", "mjpeg", "-r", String(fps), "-i", "-",
  "-c:v", "libx264", "-preset", "slow", "-crf", "18", "-pix_fmt", "yuv420p", "-movflags", "+faststart", out,
], { stdio: ["pipe", "inherit", "inherit"] }); // prettier-ignore
if (stills) fs.mkdirSync(stills, { recursive: true });

let frames = 0;
const said = [];
const shots = [];
for (const [number, shot] of SHOTS.entries()) {
  if (only.length && !only.includes(number) && !shot.always) continue;
  const code = (value) => (typeof value === "function" ? `(${value})()` : value);
  if (shot.start) await run(code(shot.start));
  await settle(shot.settle ?? 0.1);
  const total = Math.round(shot.seconds * fps);
  const start = frames / fps;
  for (let frame = 0; frame < total; frame++) {
    for (const [at, action] of shot.at ?? []) if (Math.round(at * fps) === frame) await run(code(action));
    await run(`stage.at(${frame / fps}, ${shot.seconds}); film.step(${(1000 / fps) * (shot.speed ?? 1)})`);
    const line = await run("stage.line()");
    if (line && said.at(-1)?.line !== line && !shot.quiet) said.push({ line, at: frames / fps });
    const { data } = await send("Page.captureScreenshot", { format: "jpeg", quality: 95 });
    const picture = Buffer.from(data, "base64");
    if (!film.stdin.write(picture)) await new Promise((done) => film.stdin.once("drain", done));
    if (stills && frame === Math.floor(total * 0.8)) fs.writeFileSync(path.join(stills, `${number}.jpg`), picture);
    frames++;
  }
  shots.push({ name: shot.name, start, end: frames / fps });
  console.log(`shot ${number}: ${shot.name}, ends at ${(frames / fps).toFixed(1)} s`);
}
film.stdin.end();
await new Promise((done) => film.on("close", done));
fs.writeFileSync(`${out}.json`, JSON.stringify({ case: CASE, seconds: frames / fps, shots, said }, null, 1));
socket.close();
browser.kill();
await wait(400);
fs.rmSync(profile, { recursive: true, force: true });

"""Give the silent film its voice, and cut the short picture for the README.

    python demo/finish.py SILENT.mp4 docs/media

Reads SILENT.mp4.json, which record.mjs writes: what was said when, and where each shot starts.
Needs ffmpeg and gifski.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

VOICE = Path(__file__).parent.parent / "frontend/public/voice"
GIF_SHOTS = ("the scene", "the noise goes out", "follow the light", "the jump")
GIF_WIDTH, GIF_RATE, GIF_LIMIT = 800, 15, 10_000_000
GIF_SPEED = 1.8  # a reader of the README decides in seconds
PAUSE = 0.25  # before the voice starts, so the picture comes first


def run(*command: object) -> None:
    subprocess.run([str(part) for part in command], check=True)  # noqa: S603 (fixed command)


def add_voice(film: Path, notes: dict, out: Path) -> None:
    lines = json.loads((VOICE / f"{notes['case']}.json").read_text(encoding="utf-8"))["lines"]
    said = []
    for item in notes["said"]:
        if item["line"] not in lines:
            sys.exit(f"No recording of: {item['line']}\nRun demo/voice.py first.")
        said.append((item["at"] + PAUSE, lines[item["line"]]))
    for (start, line), (following, _) in zip(
        said, [*said[1:], (notes["seconds"], {})], strict=True
    ):
        if start + line["seconds"] > following:
            print(
                f"The voice at {start:.1f} s runs {start + line['seconds'] - following:.1f} s over"
            )
    inputs = [part for _, line in said for part in ("-i", VOICE / line["file"])]
    delayed = "".join(
        f"[{n}:a]adelay={round(start * 1000)}:all=1[v{n}];" for n, (start, _) in enumerate(said, 1)
    )
    names = "".join(f"[v{n}]" for n in range(1, len(said) + 1))
    mix = f"{delayed}{names}amix=inputs={len(said)}:normalize=0,apad[a]"
    run("ffmpeg", "-y", "-loglevel", "error", "-i", film, *inputs, "-filter_complex", mix,
        "-map", "0:v", "-map", "[a]", "-shortest", "-c:v", "libx264", "-preset", "slow",
        "-crf", 23, "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "128k",
        "-movflags", "+faststart", out)  # fmt: skip


def cut_gif(film: Path, notes: dict, out: Path) -> None:
    shots = [s for s in notes["shots"] if s["name"] in GIF_SHOTS]
    keep = "+".join(f"between(t,{s['start']},{s['end'] - 0.01})" for s in shots)
    for quality in (90, 80, 70, 60, 50):
        with tempfile.TemporaryDirectory() as folder:
            run("ffmpeg", "-loglevel", "error", "-i", film, "-vf",
                f"select='{keep}',setpts=N/FRAME_RATE/TB/{GIF_SPEED},fps={GIF_RATE},scale={GIF_WIDTH}:-1:flags=lanczos",
                f"{folder}/%05d.png")  # fmt: skip
            frames = sorted(Path(folder).glob("*.png"))
            run(
                "gifski",
                "--quiet",
                "--fps",
                GIF_RATE,
                "--quality",
                quality,
                "-o",
                out,
                *frames,
            )
        size = out.stat().st_size
        print(f"{out}: {size / 1e6:.1f} MB at quality {quality}")
        if size < GIF_LIMIT:
            return


def main() -> None:
    film, folder = Path(sys.argv[1]), Path(sys.argv[2])
    notes = json.loads(Path(f"{film}.json").read_text(encoding="utf-8"))
    folder.mkdir(parents=True, exist_ok=True)
    add_voice(film, notes, folder / "demo.mp4")
    cut_gif(film, notes, folder / "demo.gif")


if __name__ == "__main__":
    main()

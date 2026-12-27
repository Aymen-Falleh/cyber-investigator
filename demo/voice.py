"""Read the lines of the recorded cases aloud, once, on this computer. No service is used.

1. In frontend/:  CAPTIONS=FOLDER npx vitest run src/story/voice.test.ts
2. Here:  uv run --no-project --with kokoro-onnx python demo/voice.py MODEL_FOLDER FOLDER
MODEL_FOLDER holds kokoro-v1.0.int8.onnx and voices-v1.0.bin from
https://github.com/thewh1teagle/kokoro-onnx/releases (the voice model is Apache 2.0).
"""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from kokoro_onnx import Kokoro

VOICE, SPEED = "bm_george", 1.0
OUT = Path(__file__).parent.parent / "frontend/public/voice"
# How a person says it, where the written form would be read badly.
SAID = [
    (r"\bLSASS\b", "L-sass"), (r"\bAPI\b", "A P I"), (r"\bSQL\b", "sequel"),
    (r"\bthedfirreport\.com\b", "The D-FIR Report"), (r"\battack\.mitre\.org\b", "MITRE"),
    (r"\bPsExec\b", "P S exec"), (r"(\d),(\d{3})", r"\1\2"),
]  # fmt: skip


def main() -> None:
    models, captions = Path(sys.argv[1]), Path(sys.argv[2])
    kokoro = Kokoro(str(models / "kokoro-v1.0.int8.onnx"), str(models / "voices-v1.0.bin"))
    OUT.mkdir(parents=True, exist_ok=True)
    used = set()
    for case in sorted(captions.glob("*.json")):
        lines = {}
        for say, text in json.loads(case.read_text(encoding="utf-8")).items():
            for pattern, spoken in SAID:
                text = re.sub(pattern, spoken, text)
            name = hashlib.sha256(f"{VOICE}{SPEED}{text}".encode()).hexdigest()[:12] + ".mp3"
            samples, rate = kokoro.create(text, voice=VOICE, speed=SPEED, lang="en-gb")
            if not (OUT / name).exists():
                encode = ["ffmpeg", "-y", "-loglevel", "error", "-f", "f32le", "-ar", str(rate),
                          "-ac", "1", "-i", "-", "-af", "loudnorm=I=-18:TP=-2", "-ar", "24000",
                          "-b:a", "48k", str(OUT / name)]  # fmt: skip
                sound = samples.astype("float32").tobytes()
                subprocess.run(encode, input=sound, check=True)  # noqa: S603 (fixed command)
            lines[say] = {"file": name, "seconds": round(len(samples) / rate, 2)}
            used.add(name)
        text = json.dumps({"lines": lines}, ensure_ascii=False, indent=1)
        (OUT / case.name).write_text(text + "\n", encoding="utf-8")
        total = round(sum(line["seconds"] for line in lines.values()))
        print(f"{case.stem}: {len(lines)} lines, {total} seconds")
    for old in set(OUT.glob("*.mp3")) - {OUT / name for name in used}:
        old.unlink()  # made by this script for a line that is no longer told


if __name__ == "__main__":
    main()

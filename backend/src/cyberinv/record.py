"""Investigate a log once and save everything that was said, so it can be replayed later.

Run: python -m cyberinv.record LOG OUT_DIR NAME "Title shown in the app"
The sample cases are real runs saved this way. Replaying one needs no key and no network.
"""

import asyncio
import json
import logging
import sys
from pathlib import Path

from cyberinv.config import get_settings
from cyberinv.desk import Desk, Run


async def record(log: Path, out: Path, name: str, title: str) -> None:
    logging.basicConfig(level=logging.WARNING)
    logging.getLogger("cyberinv").setLevel(logging.INFO)  # shows which sentences were refused
    desk = Desk(get_settings())
    await desk.open()
    run = Run(name, title)
    try:
        case = await asyncio.to_thread(desk.read_case, log)
        await desk.follow(run, case)
    finally:
        await desk.close()
    out.mkdir(parents=True, exist_ok=True)
    messages = [message.model_dump(mode="json") for message in run.messages]
    text = json.dumps(messages, ensure_ascii=False, separators=(",", ":"))
    (out / f"{name}.json").write_text(text, encoding="utf-8")
    (out / f"{name}.bin").write_bytes(run.points)
    print(f"{len(messages)} messages, {len(run.points) // 4} lights, {messages[-1]['summary']}")


if __name__ == "__main__":
    asyncio.run(record(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]))

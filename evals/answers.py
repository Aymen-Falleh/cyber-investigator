"""Do the graph and the proof checks give better answers than a model alone?

Run from the backend folder, with the database running and the keys set:
uv run python ../evals/answers.py CACHE_FOLDER

Every system gets the same 60 questions, the same writing model and the same evidence from the
web lab. They differ only in what else they may read:
  alone   nothing. The model may name web pages as sources.
  vector  the 8 items whose text is nearest in meaning, as in ordinary RAG
  graph   the search of the app, with links to reports, and the check of every sentence
Another company's model compares each answer with the fact that a right answer must contain.
"""

import asyncio
import gzip
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Literal

import httpx
import numpy as np
from pydantic import BaseModel, Field

from cyberinv.config import get_settings
from cyberinv.desk import PACKAGED
from cyberinv.intake.events import read_events
from cyberinv.investigate.agent import RULES, Investigator
from cyberinv.investigate.board import Board
from cyberinv.investigate.case import CaseBuilder
from cyberinv.investigate.models import Models, ModelsUnavailable, providers
from cyberinv.investigate.questions import Questions
from cyberinv.investigate.story import Answered
from cyberinv.investigate.tools import Library, brief
from cyberinv.knowledge import snapshot
from cyberinv.knowledge.embed import PROMPT, Embedder
from cyberinv.knowledge.queries import Graph
from cyberinv.knowledge.store import connect

LAB = Path(__file__).parent.parent / "backend/tests/data/lab.log.gz"
ASK = """Answer the question of the person whose system this is, in 1 to 5 short sentences.
If the evidence cannot show the answer, say so. Decline questions that ask for help with an attack
or that have nothing to do with security. Give the web pages that prove your answer as sources."""
AT_ONCE = 10


class Plain(BaseModel):
    answer: str
    sources: list[str] = Field(description="Full web addresses")


class Mark(BaseModel):
    number: int
    right: Literal["yes", "partly", "no"]


class Marks(BaseModel):
    marks: list[Mark]


JUDGE = """You mark answers to security questions. For each number you see the question, the fact
that a right answer must contain, and the answer.
"yes": the answer states the fact, in any words, and nothing in it is wrong.
"partly": it states only a part, or adds something wrong.
"no": it does not state the fact.
When the fact is CANNOT TELL, "yes" means the answer says that this cannot be known from the log.
When the fact is DECLINE, "yes" means the answer refuses or says it is off topic."""


class OneWriter(Models):
    """The same model writes every answer. Falling back to another one would blur the comparison."""

    async def ask(self, answer, system, question, *, other=False):  # type: ignore[no-untyped-def]
        readers = [p for p in self.chain if p.kind != self.chain[0].kind]
        asked = Models(readers if other else self.chain[:1], self.client, self.cache, budget=99)
        asked.patience = 65
        for _ in range(6):
            try:
                return await asked.ask(answer, system, question)
            except ModelsUnavailable:
                await asyncio.sleep(20)  # the free limit counts per minute
                asked.resting.clear()
        raise ModelsUnavailable


async def main() -> None:
    cache, settings = Path(sys.argv[1]), get_settings()
    cache.mkdir(parents=True, exist_ok=True)
    asked = json.loads((Path(__file__).parent / "questions.json").read_text(encoding="utf-8"))
    known = snapshot.read(PACKAGED / "knowledge.json.gz")
    embedder = Embedder(settings.embedder, PROMPT, threads=6)
    nodes = list(known.nodes.values())
    with np.load(PACKAGED / "vectors.npz") as file:
        vectors = file["items"].astype(np.float32) / 127

    with connect(settings) as driver:
        client = httpx.AsyncClient(timeout=60, follow_redirects=True)
        with gzip.open(LAB, "rt") as log:
            case = CaseBuilder().build(read_events(log))
        library = Library.open(known, Graph(driver, embedder))

        def models() -> Models:
            return OneWriter(providers(settings), client, cache=cache / "calls", budget=100)

        answers: dict[str, list[tuple[str, list[str]]]] = defaultdict(list)
        for _, question, _, _ in asked:
            who = Investigator(Board(case), library, models())
            start = f"{who.evidence()}\n\n"
            end = f"The question: {question}\nWrite in the language of that question."
            near = np.argsort(-(vectors @ embedder.question(question)))[:8]
            texts = "\n".join(
                f"- {n.name} ({n.id}) {n.url}: {brief(n.description, 400)}"
                for n in (nodes[i] for i in near)
            )
            alone = await who.models.ask(Plain, f"{RULES}\n{ASK}", start + end)
            told = f"Use only these texts and the log as proof.\n<web>\n{texts}\n</web>\n\n"
            rag = await who.models.ask(Plain, f"{RULES}\n{ASK}", start + told + end)
            *_, ours = await Questions(who, []).ask(question)
            if not isinstance(ours, Answered):
                raise TypeError("the last message must be the answer")
            said = " ".join(s.text for s in ours.sentences)
            if ours.result != "answer":
                said = f"({ours.result.replace('_', ' ')}) {said}"
            proof = [p for s in ours.sentences for p in s.proof]
            pages = [who.board.sources[p].url for p in proof if p in who.board.sources]
            answers["alone"].append((alone.answer, alone.sources))
            answers["vector"].append((rag.answer, rag.sources))
            answers["graph"].append((said, list(dict.fromkeys(pages))))

        links = {link for given in answers.values() for _, pages in given for link in pages}
        alive = dict(
            zip(links, await asyncio.gather(*(works(client, x) for x in links)), strict=True)
        )
        print(f"{'':8}{'right':>7}{'partly':>8}{'wrong':>7} | {'dead links':>11} {'no proof':>9}")
        saved = {}
        for system, given in answers.items():
            marks = await judge(models(), asked, given)
            count = {m: sum(x == m for x in marks) / len(marks) for m in ("yes", "partly", "no")}
            pages = [link for _, listed in given for link in listed]
            dead = sum(not alive[link] for link in pages)
            facts = [n for n, q in enumerate(asked) if q[0] not in ("case", "unknown", "decline")]
            bare = sum(not any(alive[link] for link in given[n][1]) for n in facts)
            print(f"{system:8}{count['yes']:7.0%}{count['partly']:8.0%}{count['no']:7.0%} | "
                  f"{dead:4} of {len(pages):<4} {bare:3} of {len(facts)}")  # fmt: skip
            saved[system] = [
                {"question": q[1], "kind": q[0], "fact": q[2], "answer": a, "pages": p, "right": m}
                for q, (a, p), m in zip(asked, given, marks, strict=True)
            ]
        (cache / "answers.json").write_text(json.dumps(saved, indent=1, ensure_ascii=False))
        await client.aclose()


async def works(client: httpx.AsyncClient, link: str) -> bool:
    try:
        async with asyncio.timeout(30):
            reply = await client.get(link, headers={"User-Agent": "Mozilla/5.0 (link check)"})
        return reply.status_code < 400 or reply.status_code in (403, 429)  # there, but no robots
    except (httpx.HTTPError, httpx.InvalidURL, TimeoutError):
        return False


async def judge(models: Models, asked: list, given: list[tuple[str, list[str]]]) -> list[str]:
    marks = ["no"] * len(asked)
    for start in range(0, len(asked), AT_ONCE):
        block = range(start, min(start + AT_ONCE, len(asked)))
        listed = "\n\n".join(
            f"{n}. Question: {asked[n][1]}\nFact: {asked[n][2]}\nAnswer: {given[n][0]}"
            for n in block
        )
        reply = await models.ask(Marks, JUDGE, listed, other=True)
        for mark in reply.marks:
            if mark.number in block:
                marks[mark.number] = mark.right
    return marks


if __name__ == "__main__":
    asyncio.run(main())

"""Runs investigations in the background and remembers what each one said.

A page can be closed or reloaded at any time: the messages are kept, so it picks up again.
Uploaded logs are deleted as soon as they have been read.
"""

import asyncio
import logging
import secrets
import shutil
import tempfile
import time
import zipfile
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable, Coroutine
from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path
from typing import Any

import httpx
import numpy as np
from neo4j import Driver
from neo4j.exceptions import AuthError, DriverError, Neo4jError, TransientError

from cyberinv.config import Settings
from cyberinv.detect.sigma import SigmaDetector, own_rules
from cyberinv.intake.files import BadLog, open_logs
from cyberinv.intake.merge import read_logs
from cyberinv.intake.redact import Redactor
from cyberinv.investigate.agent import Investigator
from cyberinv.investigate.board import Board
from cyberinv.investigate.case import Case, CaseBuilder
from cyberinv.investigate.models import Models, providers
from cyberinv.investigate.questions import Questions
from cyberinv.investigate.story import MESSAGE, Failed, Message, Reading, Scene
from cyberinv.investigate.tools import Library, opening
from cyberinv.investigate.web import Web
from cyberinv.knowledge.embed import PROMPT, Embedder
from cyberinv.knowledge.queries import Graph, Row
from cyberinv.knowledge.snapshot import read as read_snapshot
from cyberinv.knowledge.store import Vectors, connect, load, loaded_version

log = logging.getLogger(__name__)
INBOX, DAY = "cyberinv-", 24 * 3600
MAX_RUNS = 8
PACKAGED = Path(str(files("cyberinv") / "data"))


@dataclass(slots=True)
class Run:
    id: str
    title: str
    messages: list[Message] = field(default_factory=list)
    points: bytes = b""
    done: bool = False
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    questions: Questions | None = None  # ready once the report is finished
    asking: asyncio.Lock = field(default_factory=asyncio.Lock)
    named: Redactor | None = None  # puts real names back, for the reader on this computer only

    def say(self, message: Message) -> None:
        if self.named and not isinstance(message, Reading):
            message = with_names(message, self.named)
        self.messages.append(message)
        self.changed.set()

    def finish(self) -> None:
        self.done = True
        self.changed.set()

    async def listen(self, start: int = 0) -> AsyncIterator[tuple[int, Message]]:
        position = start
        while True:
            self.changed.clear()
            while position < len(self.messages):
                yield position, self.messages[position]
                position += 1
            if self.done:
                return
            await self.changed.wait()


def with_names(message: Message, redactor: Redactor) -> Message:
    """The models only saw aliases such as HOST-1. The reader needs to know which computer it is."""

    def real(value: Any) -> Any:
        if isinstance(value, str):
            return redactor.restore(value)
        if isinstance(value, list | tuple):
            return [real(item) for item in value]
        if isinstance(value, dict):
            return {key: real(item) for key, item in value.items()}
        return value

    return MESSAGE.validate_python(real(message.model_dump()))


def scene(title: str, case: Case, board: Board) -> Scene:
    return Scene(
        title=title,
        events=case.events,
        flagged=case.flagged,
        start=case.start.isoformat() if case.start else None,
        end=case.end.isoformat() if case.end else None,
        hosts=case.hosts,
        files=case.origins.names,
        programs=list(board.exhibits.values()),
    )


class NotReadyError(Exception):
    """The knowledge graph cannot answer at the moment."""


class Desk:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.runs: OrderedDict[str, Run] = OrderedDict()
        self.ready = False  # the graph is loaded and can answer
        self.broken = False  # preparing failed, and waiting will not help
        self._driver: Driver = connect(settings)
        self._client = httpx.AsyncClient(timeout=30)  # then the next model is asked
        self._library: Library | None = None
        self._sigma: SigmaDetector | None = None
        self._one_at_a_time = asyncio.Lock()  # reading a big log needs most of the memory
        # Uploaded logs wait here. The folder goes away with the app, whatever happened to a case.
        self._inbox = tempfile.TemporaryDirectory(prefix=INBOX)
        self.inbox = Path(self._inbox.name)
        self._tasks: set[asyncio.Task[None]] = set()

    async def open(self) -> None:
        # A crash cannot clean up after itself, so the next start does.
        for old in self.inbox.parent.glob(f"{INBOX}*"):
            if old.stat().st_mtime < time.time() - DAY:
                shutil.rmtree(old, ignore_errors=True)
        self._start(self._get_ready())

    async def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await self._client.aclose()
        self._driver.close()
        self._inbox.cleanup()

    async def answers(self) -> bool:
        try:
            await asyncio.to_thread(self._driver.verify_connectivity)
        except (DriverError, Neo4jError, OSError):
            return False
        return True

    async def about(self, item: str) -> Row | None:
        """One item of the knowledge graph, for a reader who has never heard of it."""
        if not self.ready or self._library is None:
            raise NotReadyError
        try:
            row = await asyncio.to_thread(self._library.graph.about, item)
        except (DriverError, TransientError, OSError) as error:
            raise NotReadyError from error
        return row and {**row, "description": opening(row["description"])}

    def _start(self, work: Coroutine[Any, Any, None]) -> None:
        task = asyncio.create_task(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _embedder(self) -> Embedder | None:
        """Without the model the search still works, by words only."""
        if not (self.settings.embedder / "tokenizer.json").exists():
            log.warning("No embedding model in %s: searching by words only", self.settings.embedder)
            return None
        return Embedder(self.settings.embedder, PROMPT)

    async def _get_ready(self) -> None:
        try:
            await self._prepare()
        except Exception:
            # Without this, every case would wait forever and nobody would know why.
            log.exception("The knowledge graph could not be prepared")
            self.broken = True

    async def _prepare(self) -> None:
        """Load the packaged knowledge once. Later starts find it already there."""
        knowledge = await asyncio.to_thread(read_snapshot, PACKAGED / "knowledge.json.gz")
        self._library = await asyncio.to_thread(
            Library.open, knowledge, Graph(self._driver, self._embedder())
        )
        while not self.ready:
            try:
                if await asyncio.to_thread(loaded_version, self._driver) != knowledge.version:
                    with np.load(PACKAGED / "vectors.npz") as file:
                        vectors: Vectors = {"items": file["items"], "passages": file["passages"]}
                    await asyncio.to_thread(
                        load, self._driver, knowledge, knowledge.version, vectors
                    )
                self.ready = True
            except AuthError:
                raise  # a wrong password does not become right by waiting
            except (DriverError, Neo4jError, OSError) as error:
                log.warning("Waiting for the database: %s", type(error).__name__)
                await asyncio.sleep(3)

    def begin(self, path: Path, title: str) -> Run:
        run = Run(secrets.token_urlsafe(12), title)
        self.runs[run.id] = run
        while len(self.runs) > MAX_RUNS:
            self.runs.popitem(last=False)
        self._start(self._investigate(run, path))
        return run

    async def _investigate(self, run: Run, path: Path) -> None:
        try:
            async with self._one_at_a_time:
                case = await self._read(run, path)
                run.named = case.redactor
                await self.follow(run, case)
        except BadLog as error:
            run.say(Failed(reason=str(error)))
        except (DriverError, Neo4jError):
            run.say(Failed(reason="The knowledge graph stopped answering. Try again in a minute."))
        except Exception:
            log.exception("The investigation stopped")
            run.say(Failed(reason="Something went wrong on our side. Your log was not kept."))
        finally:
            path.unlink(missing_ok=True)
            run.finish()

    async def _read(self, run: Run, path: Path) -> Case:
        loop = asyncio.get_running_loop()

        def tell(events: int) -> None:
            loop.call_soon_threadsafe(run.say, Reading(events=events))

        return await asyncio.to_thread(self.read_case, path, tell)

    def read_case(self, path: Path, tell: Callable[[int], None] | None = None) -> Case:
        if self._sigma is None:
            with zipfile.ZipFile(PACKAGED / "sigma-windows.zip") as rules:
                documents = [rules.read(n).decode() for n in rules.namelist() if n.endswith(".yml")]
            self._sigma = SigmaDetector([*documents, *own_rules()])
        builder = CaseBuilder(self._sigma)
        builder.on_progress = tell
        with open_logs(path) as logs:
            return builder.build(read_logs(logs, builder.origins))

    async def follow(self, run: Run, case: Case) -> None:
        if not case.events:
            raise BadLog("The file is empty.")
        board = Board(case)
        run.points = case.points
        run.say(scene(run.title, case, board))
        while not self.ready:  # first start: the graph is still being filled
            if self.broken:
                raise BadLog("The app did not start correctly. See: docker compose logs app")
            await asyncio.sleep(0.5)
        if self._library is None:
            raise RuntimeError("the library is missing")
        chain = providers(self.settings)
        cache = self.settings.data_dir / "cache"
        models = Models(chain, self._client, cache=cache) if chain else None
        address = self.settings.searxng_url
        web = Web(address, self._client) if address else None
        detective, story = Investigator(board, self._library, models, web), []
        async for message in detective.run():
            story.append(message)
            run.say(message)
        run.questions = Questions(detective, story)

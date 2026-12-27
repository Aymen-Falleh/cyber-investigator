"""HTTP entry point: the API plus the exported frontend."""

import re
import secrets
import zipfile
from collections.abc import AsyncIterable, AsyncIterator
from contextlib import asynccontextmanager
from itertools import chain, islice
from pathlib import Path
from typing import IO, Annotated
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, UploadFile
from fastapi import Path as PathParam
from fastapi.sse import EventSourceResponse, ServerSentEvent
from fastapi.staticfiles import StaticFiles
from neo4j.exceptions import DriverError, Neo4jError
from pydantic import BaseModel, Field

from cyberinv.config import get_settings
from cyberinv.desk import Desk, NotReadyError, Run
from cyberinv.intake.events import sniff
from cyberinv.intake.files import MAX_UPLOAD, BadLog, open_logs
from cyberinv.investigate.questions import MAX_QUESTIONS
from cyberinv.investigate.story import Message

CHUNK = 1024 * 1024


class Health(BaseModel):
    status: str
    graph: bool
    models: list[str]
    web_search: bool


class Opened(BaseModel):
    id: str
    kind: str
    recognised: float  # share of the first lines in a known format
    has_times: bool


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.desk = Desk(get_settings())
    await app.state.desk.open()
    yield
    await app.state.desk.close()


app = FastAPI(title="CyberInvestigator", lifespan=lifespan)


def _ours(request: Request) -> bool:
    """Whether a request comes from the app's own page, or from a program such as curl.

    Another website can point its own name at this computer, so the name is checked too.
    """
    host = request.headers.get("host", "")
    try:
        name = urlsplit(f"//{host}").hostname
    except ValueError:
        return False
    if name not in get_settings().allowed_hosts:
        return False
    if request.method in ("GET", "HEAD"):
        return True
    if site := request.headers.get("sec-fetch-site"):  # set by the browser, not by the page
        return site in ("same-origin", "none")
    origin = request.headers.get("origin")
    return origin is None or urlsplit(origin).netloc == host


@app.middleware("http")
async def protect(request: Request, call_next):  # type: ignore[no-untyped-def]
    # The app has no accounts, so another website must not be able to use it from a browser.
    if not _ours(request):
        return Response("This address is not allowed.", status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def _run(request: Request, case: str) -> Run:
    run: Run | None = request.app.state.desk.runs.get(case)
    if run is None:
        raise HTTPException(404, "This case is no longer open. Send the log again.")
    return run


@app.get("/api/health")
async def health(request: Request) -> Health:
    """Report what works. The app stays usable without models or web search."""
    settings, desk = get_settings(), request.app.state.desk
    graph = await desk.answers()
    keys = {"gemini": settings.gemini_api_key, "groq": settings.groq_api_key}
    waiting = "starting" if graph and not desk.broken else "degraded"
    return Health(
        status="ok" if graph and desk.ready else waiting,
        graph=graph,
        models=[name for name, key in keys.items() if key.get_secret_value()],
        web_search=bool(settings.searxng_url),
    )


def _name(file: UploadFile) -> str:
    return re.sub(r"[^\w.\- ]", "", Path(file.filename or "log").name)[:80] or "log"


async def _save(files: list[UploadFile], copy: IO[bytes]) -> bool:
    """Write the upload to disk. Several files go into one plain zip. False when too large."""
    size = 0
    if len(files) == 1:
        while chunk := await files[0].read(CHUNK):
            size += len(chunk)
            if size > MAX_UPLOAD:
                return False
            copy.write(chunk)
        return True
    with zipfile.ZipFile(copy, "w") as archive:
        for number, file in enumerate(files, start=1):
            name = _name(file)
            taken = {i.filename for i in archive.infolist()}
            with archive.open(f"{number}-{name}" if name in taken else name, "w") as inside:
                while chunk := await file.read(CHUNK):
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        break
                    inside.write(chunk)
            if size > MAX_UPLOAD:
                return False
    return True


@app.post("/api/cases", status_code=201)
async def open_case(request: Request, file: list[UploadFile]) -> Opened:
    """Take one or more logs and investigate them as one case. Follow it at .../events."""
    path = request.app.state.desk.inbox / secrets.token_hex(8)
    try:
        with path.open("w+b") as copy:
            fits = await _save(file, copy)
    except OSError as error:
        path.unlink(missing_ok=True)
        raise HTTPException(507, "This computer has no space left for the log.") from error
    if not fits:
        path.unlink()
        raise HTTPException(413, "This is more than 200 MB. Compress it with gzip.")
    try:
        with open_logs(path) as logs:
            summary = sniff(chain.from_iterable(islice(log.lines, 40) for log in logs))
    except (BadLog, ValueError) as error:
        path.unlink(missing_ok=True)
        raise HTTPException(422, str(error)) from error
    title = _name(file[0]) if len(file) == 1 else f"{len(file)} logs"
    run = request.app.state.desk.begin(path, title)
    return Opened(
        id=run.id,
        kind=summary.kind,
        recognised=round(summary.recognised, 2),
        has_times=summary.has_times,
    )


@app.get("/api/cases/{case}/events", response_class=EventSourceResponse)
async def follow_case(
    run: Annotated[Run, Depends(_run)], last_event_id: Annotated[int | None, Header()] = None
) -> AsyncIterable[ServerSentEvent]:
    start = last_event_id + 1 if last_event_id is not None else 0
    async for number, message in run.listen(start):
        yield ServerSentEvent(data=message, id=str(number))
    yield ServerSentEvent(event="end", data="end")


class Question(BaseModel):
    text: Annotated[str, Field(min_length=3, max_length=600)]


@app.post("/api/cases/{case}/questions")
async def ask(run: Annotated[Run, Depends(_run)], question: Question) -> list[Message]:
    """Answer one question about a finished case, with proof for every sentence."""
    if run.questions is None:
        raise HTTPException(409, "The investigation is not finished yet.")
    async with run.asking:
        if run.questions.asked >= MAX_QUESTIONS:
            raise HTTPException(429, f"A case can have {MAX_QUESTIONS} questions.")
        start = len(run.messages)
        try:
            answers = await run.questions.ask(question.text)
        except (DriverError, Neo4jError) as error:
            raise HTTPException(503, "The knowledge graph does not answer. Try again.") from error
        for message in answers:
            run.say(message)
        return run.messages[start:]


class Page(BaseModel):
    name: str
    url: str


class About(Page):
    id: str
    kind: str
    description: str
    used_by: int  # known groups that do this, or use this
    uses: int  # methods that this group or tool is known for
    defences: list[Page]


@app.get("/api/about/{item}")
async def about(request: Request, item: Annotated[str, PathParam(max_length=40)]) -> About:
    """Explain a method, group or tool in a few words, with its official page."""
    try:
        row = await request.app.state.desk.about(item)
    except NotReadyError as error:
        raise HTTPException(503, "The knowledge graph is still loading.") from error
    if row is None:
        raise HTTPException(404, "Nothing is known about this.")
    return About(**row)


@app.get("/api/cases/{case}/points")
async def points(run: Annotated[Run, Depends(_run)]) -> Response:
    return Response(run.points, media_type="application/octet-stream")


if get_settings().static_dir.is_dir():
    app.mount("/", StaticFiles(directory=get_settings().static_dir, html=True), name="web")

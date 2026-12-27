"""HTTP entry point: the API plus the exported frontend."""

import re
import tempfile
from collections.abc import AsyncIterable, AsyncIterator
from contextlib import asynccontextmanager
from itertools import chain, islice
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, UploadFile
from fastapi.sse import EventSourceResponse, ServerSentEvent
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from cyberinv.config import get_settings
from cyberinv.desk import Desk, Run
from cyberinv.intake.events import sniff
from cyberinv.intake.files import MAX_UPLOAD, BadLog, open_logs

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


@app.middleware("http")
async def protect(request: Request, call_next):  # type: ignore[no-untyped-def]
    # The app has no accounts, so another website must not be able to use it from a browser.
    if request.method == "POST" and request.headers.get("sec-fetch-site") == "cross-site":
        return Response(status_code=403)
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
    return Health(
        status="ok" if graph and desk.ready else "starting" if graph else "degraded",
        graph=graph,
        models=[name for name, key in keys.items() if key.get_secret_value()],
        web_search=bool(settings.searxng_url),
    )


@app.post("/api/cases", status_code=201)
async def open_case(request: Request, file: UploadFile) -> Opened:
    """Take a log and start investigating. Follow it at /api/cases/{id}/events."""
    with tempfile.NamedTemporaryFile(prefix="case-", delete=False) as copy:
        path, size = Path(copy.name), 0
        while chunk := await file.read(CHUNK):
            size += len(chunk)
            if size > MAX_UPLOAD:
                path.unlink()
                raise HTTPException(413, "The file is larger than 200 MB. Compress it with gzip.")
            copy.write(chunk)
    try:
        with open_logs(path) as logs:
            summary = sniff(chain.from_iterable(islice(log.lines, 40) for log in logs))
    except (BadLog, ValueError) as error:
        path.unlink(missing_ok=True)
        raise HTTPException(422, str(error)) from error
    title = re.sub(r"[^\w.\- ]", "", Path(file.filename or "log").name)[:80] or "log"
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


@app.get("/api/cases/{case}/points")
async def points(run: Annotated[Run, Depends(_run)]) -> Response:
    return Response(run.points, media_type="application/octet-stream")


if get_settings().static_dir.is_dir():
    app.mount("/", StaticFiles(directory=get_settings().static_dir, html=True), name="web")

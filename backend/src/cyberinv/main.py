"""HTTP entry point: the API plus the exported frontend."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from neo4j import AsyncGraphDatabase
from neo4j.exceptions import DriverError, Neo4jError
from pydantic import BaseModel

from cyberinv.config import get_settings


class Health(BaseModel):
    status: str
    graph: bool
    models: list[str]
    web_search: bool


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    async with AsyncGraphDatabase.driver(
        settings.neo4j_uri,
        auth=(settings.neo4j_user, settings.neo4j_password.get_secret_value()),
        connection_timeout=3,
    ) as driver:
        app.state.driver = driver
        yield


app = FastAPI(title="CyberInvestigator", lifespan=lifespan)


@app.get("/api/health")
async def health(request: Request) -> Health:
    """Report what works. The app stays usable without models or web search."""
    settings = get_settings()
    try:
        await request.app.state.driver.verify_connectivity()
        graph = True
    except (DriverError, Neo4jError, OSError):
        graph = False
    keys = {"gemini": settings.gemini_api_key, "groq": settings.groq_api_key}
    return Health(
        status="ok" if graph else "degraded",
        graph=graph,
        models=[name for name, key in keys.items() if key.get_secret_value()],
        web_search=bool(settings.searxng_url),
    )


if get_settings().static_dir.is_dir():
    app.mount("/", StaticFiles(directory=get_settings().static_dir, html=True), name="web")

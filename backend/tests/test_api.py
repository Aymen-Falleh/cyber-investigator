"""Send a log over HTTP and read the whole investigation back."""

import asyncio
import gzip
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient
from test_agent import ATTACK, library

from cyberinv.config import get_settings
from cyberinv.desk import Desk
from cyberinv.detect.sigma import SigmaDetector, own_rules
from cyberinv.intake import files
from cyberinv.main import app

LOG = "\n".join(ATTACK).encode()


@pytest.fixture
def client(monkeypatch):
    async def prepare(self):
        self._library, self._sigma, self.ready = library(False), SigmaDetector(own_rules()), True

    monkeypatch.setattr(Desk, "_prepare", prepare)
    for name in ("GEMINI_API_KEY", "GROQ_API_KEY"):
        monkeypatch.setenv(name, "")
    get_settings.cache_clear()
    with TestClient(app, base_url="http://localhost") as client:
        yield client
    get_settings.cache_clear()


def send(client, content, name="access.log", **options):
    return client.post("/api/cases", files={"file": (name, content)}, **options)


def follow(client, case, **options):
    text = client.get(f"/api/cases/{case}/events", **options).text
    data = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    return [json.loads(item) for item in data if item != '"end"']


def test_a_log_becomes_a_finished_case(client):
    reply = send(client, LOG)
    assert reply.status_code == 201 and reply.json()["kind"] == "web"
    story = follow(client, reply.json()["id"])
    assert story[0]["type"] == "scene" and story[0]["events"] == 1
    assert story[-1]["type"] == "finished"
    lights = client.get(f"/api/cases/{reply.json()['id']}/points").content
    assert len(lights) == 4 and lights[1] == 2  # one event, marked as serious


def test_several_files_are_one_case(client):
    files = [("file", ("web.log", LOG)), ("file", ("web.log", LOG))]
    case = client.post("/api/cases", files=files).json()["id"]
    story = follow(client, case)
    assert story[0]["title"] == "2 logs" and story[0]["files"] == ["web.log", "2-web.log"]
    clue = next(m for m in story if m["type"] == "clue")
    assert (clue["file"], clue["row"]) == ("web.log", 1)


def test_a_reloaded_page_continues_where_it_stopped(client):
    case = send(client, LOG).json()["id"]
    whole = follow(client, case)
    assert follow(client, case, headers={"Last-Event-ID": "2"}) == whole[3:]


def zipped(**inside):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in inside.items():
            archive.writestr(name, content)
    return data.getvalue()


@pytest.mark.parametrize(
    "content",
    [
        gzip.compress(LOG),
        zipped(log=LOG),
        "\ufeff".encode("utf-16-le") + LOG.decode().encode("utf-16-le"),
    ],
)
def test_packed_and_powershell_files_are_read(client, content):
    reply = send(client, content)
    assert reply.status_code == 201 and reply.json()["kind"] == "web"


@pytest.mark.parametrize(
    ("content", "says"),
    [
        (b"", "empty"),
        (b"\x89PNG\x00\x00\x00\x00rest", "does not look like a log"),
        (b"ElfFile\x00rest", "damaged"),
        (zipped(**{f"f{n}": LOG for n in range(31)}), "31 files"),
        (
            zipped(**{"__MACOSX/a": LOG, "photo.png": b"\x89PNG\x00\x00"}),
            "does not look like a log",
        ),
        (gzip.compress(LOG)[:20], "damaged"),
    ],
)
def test_wrong_files_get_a_useful_answer(client, content, says):
    reply = send(client, content)
    assert reply.status_code == 422 and says in reply.json()["detail"]


def test_a_small_file_cannot_unpack_into_a_huge_one(client, monkeypatch):
    monkeypatch.setattr(files, "MAX_UNPACKED", 50_000)
    reply = send(client, gzip.compress(b"\n".join([LOG] * 2000)))
    assert reply.status_code == 201  # the first lines look fine
    [last] = [m for m in follow(client, reply.json()["id"]) if m["type"] != "reading"]
    assert last["type"] == "failed" and "larger than 1 GB" in last["reason"]


def test_other_websites_cannot_use_the_app(client):
    assert send(client, LOG, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_an_unknown_case_is_a_clear_404(client):
    reply = client.get("/api/cases/nope/events")
    assert reply.status_code == 404 and "no longer open" in reply.json()["detail"]


def test_real_names_come_back_for_the_reader_only(client):
    lines = "\n".join(
        f"Dec 20 10:00:{n:02d} paris-web sshd[1]: Failed password for annabel from 203.0.113.9"
        for n in range(12)
    )
    accepted = "\nDec 20 10:01:00 paris-web sshd[1]: Accepted password for annabel from 203.0.113.9"
    case = send(client, (lines + accepted).encode()).json()["id"]
    story = follow(client, case)
    assert story[-1]["type"] == "finished"
    text = json.dumps(story)
    assert "paris-web" in text and "HOST-1" not in text


def test_questions_wait_for_the_report_and_have_a_limit(client, monkeypatch):
    case = send(client, LOG).json()["id"]
    follow(client, case)
    monkeypatch.setattr("cyberinv.main.MAX_QUESTIONS", 1)
    first = client.post(f"/api/cases/{case}/questions", json={"text": "What happened?"})
    assert first.json()[-1]["result"] == "no_model"  # no key is set in this test
    assert (
        client.post(f"/api/cases/{case}/questions", json={"text": "And then?"}).status_code == 429
    )
    assert follow(client, case)[-1]["type"] == "answered"  # a reload shows it again


def test_an_uploaded_log_never_stays_behind(monkeypatch, client):
    monkeypatch.setattr(Desk, "_investigate", lambda self, run, path: asyncio.sleep(60))
    folder = app.state.desk.inbox
    assert send(client, LOG).status_code == 201 and list(folder.iterdir())
    client.__exit__(None, None, None)  # the app stops while the case still waits
    assert not folder.exists()
    client.__enter__()


def test_a_start_that_fails_is_reported_instead_of_waiting_forever(monkeypatch):
    async def fail(self):
        raise PermissionError("embedder")

    monkeypatch.setattr(Desk, "_prepare", fail)
    get_settings.cache_clear()
    with TestClient(app, base_url="http://localhost") as client:
        story = follow(client, send(client, LOG).json()["id"])
        assert story[-1]["type"] == "failed" and "docker compose logs app" in story[-1]["reason"]
    get_settings.cache_clear()

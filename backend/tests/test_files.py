import errno
import gzip
import io
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cyberinv.intake import files
from cyberinv.intake.evtx import flat
from cyberinv.intake.files import BadLog, open_logs
from cyberinv.intake.merge import Origins, read_logs
from cyberinv.investigate.case import CaseBuilder

# From the pyevtx-rs project, MIT or Apache License 2.0
SAMPLE = gzip.decompress((Path(__file__).parent / "data" / "security.evtx.gz").read_bytes())
WEB = b"""203.0.113.9 - - [29/Jun/2016:15:24:30 +0000] "GET /a HTTP/1.1" 200 1 "-" "x"

203.0.113.9 - - [29/Jun/2016:15:24:35 +0000] "GET /b?q=1%27%20UNION%20SELECT%201 HTTP/1.1" 200 1 "-" "x"
"""  # noqa: E501


def packed(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return out.getvalue()


@pytest.fixture
def read(tmp_path):
    def run(content: bytes):
        path, origins = tmp_path / "upload", Origins()
        path.write_bytes(content)
        with open_logs(path) as logs:
            return list(read_logs(logs, origins)), origins

    return run


@pytest.mark.parametrize("wrap", [bytes, gzip.compress, lambda b: packed({"s.evtx": b})])
def test_a_windows_event_file_is_read(read, wrap):
    events, _ = read(wrap(SAMPLE))
    assert len(events) == 7
    first = events[0]
    assert (first.kind, first.host, first.fields["EventID"]) == ("windows", "temporal", 5152)
    assert first.time and first.time.year == 2016
    assert first.fields["SourceAddress"] == "23.94.153.202"


def test_several_logs_become_one_story_in_order_of_time(read):
    events, origins = read(packed({"logs/web.log.1.gz": gzip.compress(WEB), "pc.evtx": SAMPLE}))
    times = [e.time for e in events]
    assert times == sorted(times) and len(events) == 9
    assert [e.line for e in events] == list(range(1, 10))
    assert origins.names == ["web.log.1.gz", "pc.evtx"]
    assert origins.of(1) == ("web.log.1.gz", 1)
    second = next(e for e in events if e.kind == "web" and e.fields["path"] == "/b")
    assert origins.of(second.line) == ("web.log.1.gz", 3)  # the empty line still counts


def test_a_clue_points_to_its_own_file(tmp_path):
    path = tmp_path / "upload"
    path.write_bytes(packed({"web.log": WEB, "pc.evtx": SAMPLE}))
    builder = CaseBuilder()
    with open_logs(path) as logs:
        case = builder.build(read_logs(logs, builder.origins))
    [clue] = [c for c in case.clues if "injection" in c.title.lower()]
    assert case.origins.of(clue.lines[0]) == ("web.log", 3)


def test_a_single_log_keeps_its_own_line_numbers(read):
    events, origins = read(WEB)
    assert [e.line for e in events] == [1, 3] and origins.of(3) == ("", 3)


def test_files_that_are_not_logs_are_left_out(read):
    files = {
        "web.log": WEB,
        "__MACOSX/._web.log": b"x",
        "shot.png": b"\x89PNG\x00\x00\x00",
        "e": b"",
    }
    events, _ = read(packed(files))
    assert len(events) == 2


def test_an_archive_inside_an_archive_is_refused(read):
    with pytest.raises(BadLog, match="inside the archive"):
        read(packed({"web.log": WEB, "more.zip": packed({"a.log": WEB})}))


def test_all_files_share_one_size_limit(read, monkeypatch):
    monkeypatch.setattr("cyberinv.intake.files.MAX_UNPACKED", 1000)
    with pytest.raises(BadLog, match="larger than"):
        read(packed({str(n): b"a line\n" * 20 for n in range(10)}))


def test_powershell_text_is_read(read):
    events, _ = read("\ufeffGET / HTTP/1.1\r\nsecond".encode("utf-16-le"))
    assert events[1].fields["message"] == "second"


def test_old_event_shapes_are_understood():
    fields = flat(
        {
            "System": {
                "EventID": {"#attributes": {"Qualifiers": 0}, "#text": 4688},
                "Channel": "Security",
                "TimeCreated": {"#attributes": {"SystemTime": "2026-01-01T00:00:00Z"}},
            },
            "EventData": {"NewProcessName": "C:\\a.exe", "Data": {"#text": ["one", "two"]}},
        }
    )
    assert fields["EventID"] == 4688 and fields["Image"] == "C:\\a.exe"
    assert fields["Data"] == "one\ntwo"
    cleared = {
        "System": {"EventID": 1102},
        "UserData": {"LogFileCleared": {"SubjectUserName": "x"}},
    }
    assert flat(cleared)["SubjectUserName"] == "x"


def test_syslog_without_a_year_is_never_in_the_future(read):
    events, _ = read(b"Dec 31 23:59:59 web sshd[1]: hello\nFeb 29 10:00:00 web sshd[1]: leap day")
    now = datetime.now(UTC)
    assert all(e.time and (e.time - now).days <= 1 for e in events)
    assert now.year - events[0].time.year <= 1 and events[1].time.day == 29


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_a_tar_from_a_server_is_read(read, mode):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as archive:
        for name, content in {"log/a.log": WEB, "log/b.log.1.gz": gzip.compress(WEB)}.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    events, origins = read(out.getvalue())
    assert len(events) == 4 and origins.names == ["a.log", "b.log.1.gz"]


def test_caddy_and_vercel_requests_are_web_events(read):
    caddy = (
        b'{"ts":1767225600.5,"request":{"client_ip":"203.0.113.9","method":"GET","host":"a.test",'
        b'"uri":"/x?id=1","headers":{"User-Agent":["curl/8"]}},"status":404}\n'
    )
    vercel = b'{"timestamp":1767225601000,"requestMethod":"POST","requestPath":"/y","httpStatus":7}'
    first, second = read(caddy + vercel)[0]
    assert (first.kind, first.ip, first.host) == ("web", "203.0.113.9", "a.test")
    assert first.fields["path"] == "/x" and first.fields["query"] == "id=1"
    assert first.fields["agent"] == "curl/8" and first.time and first.time.year == 2026
    assert (second.kind, second.fields["path"], second.fields["status"]) == ("web", "/y", 7)


def test_a_full_disk_is_not_blamed_on_the_file(tmp_path, monkeypatch):
    def full(*_):
        raise OSError(errno.ENOSPC, "No space left on device")

    path = tmp_path / "a.log"
    path.write_text("x\n")
    monkeypatch.setattr(files, "_lines", full)
    with pytest.raises(files.BadLog, match="no space left"), files.open_logs(path):
        pass


def test_a_damaged_windows_log_is_not_called_empty(read):
    with pytest.raises(BadLog, match="damaged"):
        read(SAMPLE[:4096] + bytes(9000))

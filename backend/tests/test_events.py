import json
from datetime import UTC, datetime

import pytest

from cyberinv.intake.events import parse_line, parse_time, read_events, sniff

NGINX = (
    '203.0.113.9 - bob [27/Dec/2026:10:00:01 +0100] "GET /item?id=1%27%20OR%201=1 HTTP/1.1" '
    '500 12 "-" "sqlmap/1.8"'
)


def test_nginx():
    e = parse_line(NGINX, 7)
    assert (e.line, e.kind, e.ip, e.user) == (7, "web", "203.0.113.9", "bob")
    assert e.time == datetime(2026, 12, 27, 9, 0, 1, tzinfo=UTC)
    assert e.fields["path"] == "/item" and e.fields["query"].startswith("id=1")
    assert e.fields["status"] == 500 and e.fields["agent"] == "sqlmap/1.8"


def test_malformed_request_is_kept_as_evidence():
    e = parse_line('1.2.3.4 - - [27/Dec/2026:10:00:01 +0000] "\\x16\\x03\\x01" 400 0', 1)
    assert e.kind == "web" and e.fields["path"] == "\\x16\\x03\\x01"


@pytest.mark.parametrize(
    "prefix", ["", "2026-12-27T10:00:01.123456789Z ", "api-1  | 2026-12-27T10:00:01.123456789Z "]
)
def test_uvicorn_plain_docker_and_compose(prefix):
    e = parse_line(
        prefix + 'INFO:     172.18.0.1:5000 - "POST /login HTTP/1.1" 401 Unauthorized', 1
    )
    assert (e.kind, e.ip, e.fields["path"], e.fields["status"]) == (
        "web",
        "172.18.0.1",
        "/login",
        401,
    )
    assert (e.time is not None) == bool(prefix)
    assert e.host == ("api-1" if "|" in prefix else "")


def test_docker_json_file():
    line = json.dumps({"log": NGINX + "\n", "stream": "stdout", "time": "2026-12-27T09:00:02Z"})
    e = parse_line(line, 3)
    assert e.kind == "web" and e.line == 3 and e.raw == line


def test_vercel_export():
    line = json.dumps(
        {"timestampInMs": 1798362001000, "requestPath": "/api/x?a=1", "requestMethod": "GET",
         "responseStatusCode": 200, "domain": "shop.example"}
    )  # fmt: skip
    e = parse_line(line, 1)
    assert e.kind == "web" and e.fields["path"] == "/api/x" and e.fields["query"] == "a=1"
    assert e.time.year == 2026


def test_ssh():
    message = "Failed password for invalid user joe from 203.0.113.9 port 1"
    e = parse_line(f"Dec 27 10:00:01 web1 sshd[99]: {message}", 1)
    assert (e.kind, e.host, e.user, e.ip) == ("auth", "web1", "joe", "203.0.113.9")


def test_windows():
    line = json.dumps({"EventID": 1, "Channel": "Sysmon", "Hostname": "PC1", "User": "D\\ann",
                       "@timestamp": "2020-05-02T02:55:26.493Z"})  # fmt: skip
    e = parse_line(line, 1)
    assert (e.kind, e.host, e.user) == ("windows", "PC1", "D\\ann") and e.time.year == 2020


def test_bad_lines_never_crash_or_disappear():
    lines = ["{broken", "[" * 5000, "\x00\xff", "", "plain words", '{"a":1}', "null"]
    assert [e.line for e in read_events(lines)] == [1, 2, 3, 5, 6, 7]


@pytest.mark.parametrize("value", [None, "", True, "soon", 1e300, -1e300, float("nan")])
def test_bad_times(value):
    assert parse_time(value) is None


def test_sniff():
    assert sniff([NGINX] * 9 + ["odd"]).kind == "web"
    assert sniff([NGINX] * 9 + ["odd"]).recognised == 0.9
    with pytest.raises(ValueError, match="empty"):
        sniff(["", "\n"])


def test_syslog_with_a_utc_time_is_not_mistaken_for_docker():
    event = parse_line(
        "2026-12-27T10:00:01Z shop sshd[1]: Failed password for root from 198.51.100.7 port 1", 1
    )
    assert event is not None
    assert (event.kind, event.host, event.ip) == ("auth", "shop", "198.51.100.7")

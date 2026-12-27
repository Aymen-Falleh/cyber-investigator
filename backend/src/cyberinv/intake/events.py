"""Read many log formats into one event shape, one line at a time.

Files can be hundreds of megabytes, so nothing here keeps the whole file in memory.
Every event keeps its line number: later claims must point back to an exact line.
"""

import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

Kind = Literal["windows", "web", "auth", "json", "text"]

MAX_LINE = 256 * 1024
SNIFF_LINES = 200
SIGN_INS = {4624, 4625, 4768, 4771, 4776}  # Windows events


@dataclass(slots=True)
class Event:
    line: int
    kind: Kind
    time: datetime | None = None
    host: str = ""
    user: str = ""
    ip: str = ""
    fields: dict[str, Any] = field(default_factory=dict)
    raw: str = ""
    source: int = 0  # which of the uploaded files


_ACCESS = re.compile(
    # A visitor chooses the user name, and it may contain spaces.
    r'^(?P<ip>\S+) \S+ (?P<user>.*?) \[(?P<time>[^\]]{5,40})\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r"(?P<status>\d{3}) (?P<size>\d{1,18}|-)"
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)
_UVICORN = re.compile(
    r"^(?:INFO|WARNING|ERROR):?\s+(?P<ip>[0-9a-fA-F.:]+):\d+ - "
    r'"(?P<request>[^"]*)" (?P<status>\d{3})'
)
_SYSLOG = re.compile(
    r"^(?P<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    # A name that ends in ":" is a program, as in the start-up lines of the Nginx container.
    r"(?P<host>\S+)(?<!:) (?P<program>[\w./-]+(?:\(\w+\))?)(?:\[(?P<pid>\d+)\])?: (?P<message>.*)$"
)
# Older Linux: "sshd(pam_unix)[4]: authentication failure; ... rhost=203.0.113.5  user=root"
_PAM_FAILED = re.compile(r"^authentication failure;.*\brhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?")
_DOCKER_TIME = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z) (.*)$", re.S)
# "web-1  | message", as printed by docker compose logs
_COMPOSE = re.compile(r"^(?P<service>[A-Za-z0-9][\w.-]*)\s+\| ?(?P<rest>.*)$", re.S)
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SSH_USER = re.compile(r"(?:for (?:invalid user )?|user )(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")


def _without_year(text: str, pattern: str) -> datetime:
    """Classic syslog has no year, so take the latest year that is not in the future."""
    tomorrow = datetime.now() + timedelta(days=1)
    for year in range(tomorrow.year, tomorrow.year - 9, -1):  # Feb 29 can be up to 8 years back
        try:
            parsed = datetime.strptime(f"{year} {text}", f"%Y {pattern}")
        except ValueError:
            continue
        if parsed <= tomorrow:
            return parsed
    raise ValueError(text)


def parse_time(value: Any) -> datetime | None:
    """Parse the time formats these logs use. Times without a zone are taken as UTC."""
    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, int | float):
        try:
            return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, UTC)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    parsed: datetime | None = None
    try:
        # Python keeps at most six decimals; Docker writes nine.
        parsed = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text))
    except ValueError:
        for pattern in ("%d/%b/%Y:%H:%M:%S %z", "%b %d %H:%M:%S"):
            try:
                if pattern.startswith("%b"):
                    parsed = _without_year(text, pattern)
                else:
                    parsed = datetime.strptime(text, pattern)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _dash(value: str | None) -> str:
    return "" if value in (None, "-") else str(value)


def _request_fields(request: str, status: str) -> dict[str, Any]:
    parts = request.split(" ")
    if len(parts) >= 3 and parts[-1].startswith("HTTP/"):
        method, target = parts[0], " ".join(parts[1:-1])
    else:  # scanners often send requests that are not valid HTTP
        method, target = "", request
    path, _, query = target.partition("?")
    return {"method": method, "path": path, "query": query, "status": int(status)}


def _pick(data: dict[str, Any], *names: str) -> Any:
    for name in names:
        if data.get(name) not in (None, "", "-"):
            return data[name]
    return ""


def _from_json(data: dict[str, Any], line: int, raw: str) -> Event:
    if "EventID" in data and ("Channel" in data or "SourceName" in data):
        if re.fullmatch(r"\d{1,5}", str(data["EventID"])):
            data["EventID"] = int(data["EventID"])  # some programs export it as text
        event = Event(line, "windows", fields=data, raw=raw)
        event.time = parse_time(_pick(data, "@timestamp", "UtcTime", "TimeCreated", "EventTime"))
        event.host = str(_pick(data, "Hostname", "Computer"))
        # For a sign-in, the subject is the computer itself. The target is who signs in.
        names = ("User", "SubjectUserName", "TargetUserName")
        event.user = str(_pick(data, *(names[::-1] if data["EventID"] in SIGN_INS else names)))
        event.ip = str(_pick(data, "SourceIp", "IpAddress"))
        return event
    # Vercel nests the request under "proxy", Caddy under "request".
    nested = [data[name] for name in ("proxy", "request") if isinstance(data.get(name), dict)]
    merged = dict(data)
    for part in nested:
        merged |= part
    headers = merged.get("headers")
    if isinstance(headers, dict) and headers.get("User-Agent"):
        agent = headers["User-Agent"]
        merged["user_agent"] = agent[0] if isinstance(agent, list) else agent
    status = _pick(merged, "statusCode", "responseStatusCode", "httpStatus", "status")
    path = _pick(merged, "path", "requestPath", "uri", "url")
    event = Event(line, "web" if path and status else "json", fields=dict(data), raw=raw)
    event.time = parse_time(_pick(merged, "timestamp", "timestampInMs", "time", "@timestamp", "ts"))
    event.host = str(_pick(merged, "host", "domain", "service"))
    event.ip = str(_pick(merged, "clientIp", "client_ip", "remote_ip", "remote_addr", "ip"))
    if event.kind == "web":
        target, _, query = str(path).partition("?")
        code = int(status) if re.fullmatch(r"[0-9]{1,3}", str(status)) else 0
        event.fields |= {
            "method": str(_pick(merged, "method", "requestMethod")),
            "path": target,
            "query": query or str(merged.get("query", "")),
            "status": code,
            "agent": str(_pick(merged, "userAgent", "user_agent", "requestUserAgent")),
            "referer": str(_pick(merged, "referer", "referrer", "requestReferrer")),
        }
    return event


def parse_line(text: str, line: int) -> Event | None:
    """Parse one line. Unknown lines are kept as text, never silently dropped."""
    raw = text.rstrip("\r\n")
    body = _ANSI.sub("", raw)[:MAX_LINE]
    if not body.strip():
        return None

    service, stamp = "", None
    if not body.startswith("{") and (compose := _COMPOSE.match(body)):
        service, body = compose["service"], compose["rest"]
    whole = body  # a UTC syslog time looks just like the one Docker adds
    if docker := _DOCKER_TIME.match(body):
        stamp, body = parse_time(docker[1]), docker[2]

    if body.startswith("{"):
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):  # also numbers with thousands of digits
            data = None
        if isinstance(data, dict):
            if isinstance(data.get("log"), str) and "stream" in data:  # Docker's json-file
                inner = parse_line(data["log"], line)
                if inner is None:
                    return None
                inner.raw = raw
                inner.time = inner.time or parse_time(data.get("time"))
                return inner
            event = _from_json(data, line, raw)
            event.time = event.time or stamp
            event.host = event.host or service
            return event

    if match := _ACCESS.match(body):
        fields = _request_fields(match["request"], match["status"])
        fields |= {"agent": _dash(match["agent"]), "referer": _dash(match["referer"])}
        fields["size"] = int(match["size"]) if match["size"] != "-" else 0
        time = parse_time(match["time"]) or stamp
        return Event(line, "web", time, service, _dash(match["user"]), match["ip"], fields, raw)
    if match := _UVICORN.match(body):
        fields = _request_fields(match["request"], match["status"])
        return Event(line, "web", stamp, service, "", match["ip"], fields, raw)
    if match := _SYSLOG.match(body) or _SYSLOG.match(whole):
        fields = {"program": match["program"], "message": match["message"]}
        who = _SSH_USER.search(match["message"])
        if match["program"].endswith("(pam_unix)"):
            who = _PAM_FAILED.match(match["message"])
        user, ip = (who["user"] or "", who["ip"]) if who else ("", "")
        return Event(line, "auth", parse_time(match["time"]), match["host"], user, ip, fields, raw)
    return Event(line, "text", stamp, service, fields={"message": body}, raw=raw)


def read_events(lines: Iterable[str]) -> Iterator[Event]:
    for number, text in enumerate(lines, start=1):
        if (event := parse_line(text, number)) is not None:
            yield event


@dataclass(frozen=True)
class LogSummary:
    kind: Kind
    recognised: float
    has_times: bool


def sniff(lines: Iterable[str]) -> LogSummary:
    """Say what a file looks like from its first lines, so the user can be told early."""
    events = []
    for event in read_events(lines):
        events.append(event)
        if len(events) >= SNIFF_LINES:
            break
    if not events:
        raise ValueError("The file is empty.")
    kinds: Counter[Kind] = Counter(e.kind for e in events)
    known = len(events) - kinds["text"]
    kind: Kind = max((k for k in kinds if k != "text"), key=lambda k: kinds[k], default="text")
    return LogSummary(kind, known / len(events), sum(e.time is not None for e in events) > 0)

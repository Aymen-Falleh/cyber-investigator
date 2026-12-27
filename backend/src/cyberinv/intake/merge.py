"""Read several logs as one, ordered by time.

An intrusion leaves marks in the web server, the app and the system. Merged, they tell one
story. Each event gets a new number, and `Origins` remembers its own file and line.
"""

import heapq
from array import array
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime

from cyberinv.intake.events import Event, read_events
from cyberinv.intake.files import LogFile

_START = datetime.min.replace(tzinfo=UTC)


class Origins:
    """Six bytes per event, because a log can have millions."""

    def __init__(self, names: Iterable[str] = ()) -> None:
        self.names = list(names)
        self._file, self._line = array("H"), array("I")

    def add(self, file: int, line: int) -> None:
        self._file.append(file)
        self._line.append(line)

    def of(self, number: int) -> tuple[str, int]:
        """The file and the line in it. A single log keeps its own numbers and has no name."""
        if not self._line:
            return "", number
        return self.names[self._file[number - 1]], self._line[number - 1]


def read_logs(logs: list[LogFile], origins: Origins) -> Iterator[Event]:
    if len(logs) == 1:
        yield from read_events(logs[0].lines)
        return
    origins.names = [log.name for log in logs]

    def timed(index: int, log: LogFile) -> Iterator[tuple[datetime, int, Event]]:
        # A line without a time, or with an earlier one, stays behind the line before it.
        last = _START
        for event in read_events(log.lines):
            event.source = index
            last = max(last, event.time or last)
            yield last, index, event

    streams = [timed(index, log) for index, log in enumerate(logs)]
    merged = heapq.merge(*streams, key=lambda item: item[:2])
    for number, (_, index, event) in enumerate(merged, start=1):
        origins.add(index, event.line)
        event.line = number
        yield event

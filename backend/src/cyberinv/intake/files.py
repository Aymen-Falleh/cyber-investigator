"""Open an uploaded log safely: text, .evtx, .gz, or a .zip with one or more of these inside."""

import gzip
import io
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Any

from cyberinv.intake.evtx import MAGIC, evtx_lines

MAX_UPLOAD = 200 * 1024 * 1024
MAX_UNPACKED = 1024 * 1024 * 1024
MAX_LINE = 1024 * 1024
MAX_FILES = 30
GZIP, ZIP = b"\x1f\x8b", b"PK\x03\x04"
UTF16 = {b"\xff\xfe": "utf-16-le", b"\xfe\xff": "utf-16-be"}


class BadLog(Exception):
    """The message is written for the person who chose the file."""


@dataclass(frozen=True, slots=True)
class LogFile:
    name: str
    lines: Iterator[str]


class _Budget:
    """Stops a small archive that unpacks into a huge one. Shared by all files of an upload."""

    def __init__(self) -> None:
        self.used = 0

    def spend(self, size: int) -> None:
        self.used += size
        if self.used > MAX_UNPACKED:
            raise BadLog("The unpacked log is larger than 1 GB. Send a shorter time range.")


def _text(file: IO[bytes], start: bytes, budget: _Budget) -> Iterator[str]:
    if encoding := UTF16.get(start[:2]):  # PowerShell saves text this way by default
        for text in io.TextIOWrapper(file, encoding, "replace"):
            budget.spend(len(text) * 2)
            yield text.lstrip("\ufeff")
        return
    while chunk := file.readline(MAX_LINE):
        budget.spend(len(chunk))
        yield chunk.decode("utf-8", "replace").lstrip("\ufeff")


def _saved(file: IO[bytes], budget: _Budget, stack: ExitStack[bool | None]) -> Path:
    """The .evtx reader needs a real file, so an archived one is unpacked first."""
    copy = stack.enter_context(tempfile.NamedTemporaryFile(prefix="case-", suffix=".evtx"))
    while chunk := file.read(1024 * 1024):
        budget.spend(len(chunk))
        copy.write(chunk)
    copy.flush()
    return Path(copy.name)


def _lines(raw: IO[bytes], budget: _Budget, stack: ExitStack[bool | None]) -> Iterator[str] | None:
    """The lines of one file, or None when it is not a log."""
    file: Any = io.BufferedReader(raw)
    start = file.peek(8)[:8]
    if start.startswith(GZIP):  # rotated logs are often compressed one by one
        file = io.BufferedReader(stack.enter_context(gzip.open(file, "rb")))
        start = file.peek(8)[:8]
    if start.startswith(MAGIC):
        return evtx_lines(_saved(file, budget, stack))
    if start.startswith(ZIP):
        raise BadLog("There is an archive inside the archive. Unpack the inner one first.")
    if b"\x00" in start and start[:2] not in UTF16:
        return None
    return _text(file, start, budget)


def _members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    def hidden(name: str) -> bool:  # macOS adds such files to every zip
        return any(part.startswith((".", "__MACOSX")) for part in PurePosixPath(name).parts)

    members = [i for i in archive.infolist() if not i.is_dir() and i.file_size]
    members = [i for i in members if not hidden(i.filename)]
    if len(members) > MAX_FILES:
        raise BadLog(f"The zip has {len(members)} files. Choose the {MAX_FILES} most useful logs.")
    return members


def _names(members: list[zipfile.ZipInfo]) -> list[str]:
    short = [PurePosixPath(i.filename).name for i in members]
    return short if len(set(short)) == len(short) else [i.filename for i in members]


@contextmanager
def open_logs(path: Path) -> Iterator[list[LogFile]]:
    """Give every log in the upload. Lines are read one at a time, never a whole file."""
    budget, logs = _Budget(), []
    try:
        with ExitStack() as stack:
            raw = stack.enter_context(path.open("rb"))
            if raw.read(4) == ZIP:
                archive = stack.enter_context(zipfile.ZipFile(path))
                members = _members(archive)
                for name, member in zip(_names(members), members, strict=True):
                    inside = stack.enter_context(archive.open(member))
                    if (lines := _lines(inside, budget, stack)) is not None:
                        logs.append(LogFile(name, lines))
            else:
                raw.seek(0)
                if (lines := _lines(raw, budget, stack)) is not None:
                    logs.append(LogFile("", lines))
            if not logs:
                raise BadLog("This does not look like a log. Choose a text, .evtx, .gz or .zip.")
            yield logs
    except (zipfile.BadZipFile, gzip.BadGzipFile, EOFError, OSError, RuntimeError) as error:
        raise BadLog("The file is damaged or protected with a password.") from error

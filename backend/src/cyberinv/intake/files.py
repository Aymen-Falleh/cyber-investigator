"""Open an uploaded log safely: text, .evtx, .gz, or a .zip or .tar.gz with several inside."""

import errno
import gzip
import io
import tarfile
import tempfile
import zipfile
import zlib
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
FULL = (errno.ENOSPC, errno.EDQUOT)
BROKEN = "The file is damaged or protected with a password."
GZIP, ZIP = b"\x1f\x8b", b"PK\x03\x04"
UTF16 = {b"\xff\xfe": "utf-16-le", b"\xfe\xff": "utf-16-be"}
NOT_A_LOG = "This does not look like a log. Choose a text, .evtx, .gz, .zip or .tar.gz file."
DAMAGED = (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, RuntimeError)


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
        reader = io.TextIOWrapper(file, encoding, "replace")
        while text := reader.readline(MAX_LINE):  # a file can be one endless line
            budget.spend(len(text) * 2)
            yield text.lstrip("\ufeff")
        return
    while chunk := file.readline(MAX_LINE):
        budget.spend(len(chunk))
        yield chunk.decode("utf-8", "replace").lstrip("\ufeff")


def _saved(file: IO[bytes], budget: _Budget, stack: ExitStack[bool | None]) -> Path:
    """Unpack to a file that deletes itself, for readers that need to jump around in it."""
    copy = stack.enter_context(tempfile.NamedTemporaryFile(prefix="case-"))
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


def _wanted(name: str, size: int) -> bool:
    """Leave out empty files and the hidden ones that macOS adds to every archive."""
    parts = PurePosixPath(name).parts
    return size > 0 and not any(p.startswith((".", "__MACOSX")) and p != "." for p in parts)


def _names(full: list[str]) -> list[str]:
    if len(full) > MAX_FILES:
        raise BadLog(f"There are {len(full)} files. Choose the {MAX_FILES} most useful logs.")
    short = [PurePosixPath(name).name for name in full]
    return short if len(set(short)) == len(short) else full


def _is_tar(raw: IO[bytes]) -> bool:
    raw.seek(0)
    try:
        start = gzip.open(raw).read(512) if raw.read(2) == GZIP and not raw.seek(0) else b""
        if not start:
            raw.seek(0)
            start = raw.read(512)
    except (gzip.BadGzipFile, zlib.error, EOFError):
        start = b""
    raw.seek(0)
    return start[257:262] == b"ustar"


def _from_zip(path: Path, budget: _Budget, stack: ExitStack[bool | None]) -> Iterator[LogFile]:
    archive = stack.enter_context(zipfile.ZipFile(path))
    members = [i for i in archive.infolist() if _wanted(i.filename, i.file_size)]
    for name, member in zip(_names([i.filename for i in members]), members, strict=True):
        inside = stack.enter_context(archive.open(member))
        if (lines := _lines(inside, budget, stack)) is not None:
            yield LogFile(name, lines)


def _from_tar(raw: IO[bytes], stack: ExitStack[bool | None]) -> Iterator[LogFile]:
    """A tar can only be read from front to back, so its logs are unpacked first."""
    unpacking, budget = _Budget(), _Budget()
    archive = stack.enter_context(tarfile.open(fileobj=raw, mode="r:*"))
    copies: list[tuple[str, Path]] = []
    for member in archive:
        if member.isreg() and _wanted(member.name, member.size):
            inside = archive.extractfile(member)
            if inside is not None and len(copies) <= MAX_FILES:
                copies.append((member.name, _saved(inside, unpacking, stack)))
    for name, (_, copy) in zip(_names([n for n, _ in copies]), copies, strict=True):
        if (lines := _lines(stack.enter_context(copy.open("rb")), budget, stack)) is not None:
            yield LogFile(name, lines)


@contextmanager
def open_logs(path: Path) -> Iterator[list[LogFile]]:
    """Give every log in the upload. Lines are read one at a time, never a whole file."""
    budget = _Budget()
    logs: list[LogFile] = []
    try:
        with ExitStack() as stack:
            raw = stack.enter_context(path.open("rb"))
            if raw.read(4) == ZIP:
                logs = list(_from_zip(path, budget, stack))
            elif _is_tar(raw):
                logs = list(_from_tar(raw, stack))
            elif (lines := _lines(raw, budget, stack)) is not None:
                logs = [LogFile("", lines)]
            if not logs:
                raise BadLog(NOT_A_LOG)
            yield logs
    except OSError as error:
        if error.errno in FULL:
            raise BadLog("This computer has no space left to unpack the log.") from error
        raise BadLog(BROKEN) from error
    except (
        zipfile.BadZipFile,
        tarfile.TarError,
        gzip.BadGzipFile,
        zlib.error,
        EOFError,
        RuntimeError,
    ) as error:
        raise BadLog(BROKEN) from error

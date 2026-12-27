"""Open an uploaded log safely: plain text, .gz, or a .zip with one log inside."""

import gzip
import io
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO

MAX_UPLOAD = 200 * 1024 * 1024
MAX_UNPACKED = 1024 * 1024 * 1024
MAX_LINE = 1024 * 1024


class BadLog(Exception):
    """The message is written for the person who chose the file."""


@contextmanager
def _open(path: Path) -> Iterator[IO[bytes]]:
    with path.open("rb") as begin:
        start = begin.read(8)
    if start.startswith(b"ElfFile"):
        raise BadLog(
            "This is a Windows .evtx file, which cannot be read yet. In Event Viewer, "
            "export it as JSON, or follow the Windows guide."
        )
    try:
        if start.startswith(b"PK\x03\x04"):
            with zipfile.ZipFile(path) as archive:
                names = [i for i in archive.infolist() if not i.is_dir()]
                if len(names) != 1:
                    raise BadLog("The zip must contain exactly one log file.")
                with archive.open(names[0]) as inside:
                    yield inside
        elif start.startswith(b"\x1f\x8b"):
            with gzip.open(path, "rb") as inside:
                yield io.BufferedReader(inside)
        else:
            if b"\x00" in start[:8] and not start.startswith((b"\xff\xfe", b"\xfe\xff")):
                raise BadLog("This does not look like a log. Choose a text, .gz or .zip file.")
            with path.open("rb") as text:
                yield text
    except (zipfile.BadZipFile, gzip.BadGzipFile, EOFError, RuntimeError) as error:
        raise BadLog("The archive is damaged or protected with a password.") from error


@contextmanager
def lines_of(path: Path) -> Iterator[Iterator[str]]:
    """Give the lines one at a time, and stop when a small file unpacks into a huge one."""
    with path.open("rb") as begin:
        mark = begin.read(2)
    encoding = {b"\xff\xfe": "utf-16-le", b"\xfe\xff": "utf-16-be"}.get(mark, "utf-8")

    def read(file: IO[bytes]) -> Iterator[str]:
        if encoding != "utf-8":  # PowerShell saves text this way by default
            for text in io.TextIOWrapper(file, encoding, "replace"):
                yield text.lstrip("\ufeff")
            return
        total = 0
        while chunk := file.readline(MAX_LINE):
            total += len(chunk)
            if total > MAX_UNPACKED:
                raise BadLog("The unpacked log is larger than 1 GB. Send a shorter time range.")
            yield chunk.decode("utf-8", "replace").lstrip("\ufeff")

    with _open(path) as file:
        yield read(file)

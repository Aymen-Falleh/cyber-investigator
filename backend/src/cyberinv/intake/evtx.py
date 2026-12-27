"""Read Windows .evtx files, the format Event Viewer and wevtutil save.

Records that were deleted but not yet overwritten are read too, and marked. An intruder who
clears a log often leaves them behind.
"""

import json
import struct
import warnings
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from evtx import PyEvtxParser

MAGIC = b"ElfFile"
# A damaged record is skipped. One bad record must not hide the rest of the log.
warnings.filterwarnings("ignore", category=RuntimeWarning, module=__name__.replace(".", r"\."))


def _attribute(system: dict[str, Any], part: str, name: str) -> Any:
    return ((system.get(part) or {}).get("#attributes") or {}).get(name)


def _data(event: dict[str, Any]) -> dict[str, Any]:
    """The named values of an event. Some old events only have a list without names."""
    data = event.get("EventData")
    if not isinstance(data, dict):
        boxes = event.get("UserData")  # one more level, such as {"LogFileCleared": {...}}
        data = next(iter(boxes.values()), {}) if isinstance(boxes, dict) and boxes else {}
    if not isinstance(data, dict):
        return {}
    named = {k: v for k, v in data.items() if not k.startswith("#") and k != "Data"}
    if (rest := data.get("Data")) is not None:
        values = rest.get("#text", rest) if isinstance(rest, dict) else rest
        named["Data"] = "\n".join(map(str, values)) if isinstance(values, list) else values
    return named


def flat(event: dict[str, Any]) -> dict[str, Any]:
    """One level of plain names, as the detection rules expect."""
    system = event.get("System") or {}
    number = system.get("EventID")
    if isinstance(number, dict):  # old programs add a qualifier
        number = number.get("#text")
    fields = _data(event) | {
        "EventID": number,
        "Channel": system.get("Channel") or "",
        "Computer": system.get("Computer") or "",
        "Provider_Name": _attribute(system, "Provider", "Name") or "",
        "SourceName": _attribute(system, "Provider", "Name") or "",
        "@timestamp": _attribute(system, "TimeCreated", "SystemTime"),
    }
    if number == 4688:  # the same facts as Sysmon's event 1, under other names
        fields.setdefault("Image", fields.get("NewProcessName", ""))
        fields.setdefault("ParentImage", fields.get("ParentProcessName", ""))
    return fields


def _is_empty(path: Path) -> bool:
    """A sound file that never held a record: its header says that the next one is number 1."""
    with path.open("rb") as file:
        head = file.read(48)
    if len(head) < 48:
        return False
    (following,), (size,) = struct.unpack_from("<Q", head, 24), struct.unpack_from("<H", head, 40)
    return bool(following <= 1 and size == 4096)


def evtx_lines(path: Path) -> Iterator[str]:
    """One JSON line per record, so the rest of the app needs no second reader."""
    parser = PyEvtxParser(str(path), skip_errors=True, recover_records=True)
    found = False
    for record in parser.records_json():
        found = True
        fields = flat(json.loads(record["data"]).get("Event") or {})
        if record["recovered"]:
            fields["Recovered"] = True
        yield json.dumps(fields, ensure_ascii=False)
    if not found and not _is_empty(path):
        raise EOFError("no readable record")  # damaged, which is not the same as empty

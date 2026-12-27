"""How much of a planned attack do the rules find in a recording of it?

In backend/:  uv run --frozen python ../evals/recording.py PLAN.yaml RECORDING.zip DAY
PLAN.yaml: apt29/Emulation_Plan/yaml/APT29.yaml from the Adversary Emulation Library.
RECORDING.zip: apt29_evals_day1_manual.zip or day2, from Security-Datasets. DAY: 1 or 2.
"""

import re
import sys
import zipfile
from pathlib import Path

import yaml

from cyberinv.desk import PACKAGED
from cyberinv.detect.sigma import SigmaDetector, own_rules
from cyberinv.intake import files
from cyberinv.intake.merge import read_logs
from cyberinv.investigate.case import CaseBuilder
from cyberinv.knowledge import snapshot

STEPS = {1: range(1, 11), 2: range(11, 21)}  # the steps of the plan done on each day


def main() -> None:
    plan, recording, day = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
    known = snapshot.read(PACKAGED / "knowledge.json.gz")

    def parent(technique: str) -> str:
        return known.current(technique)[:5]

    steps = [
        (item["name"], parent(item["technique"]["attack_id"]))
        for item in yaml.safe_load(plan.read_text(encoding="utf-8"))
        if "technique" in item
        and (number := re.match(r"\d+", str(item.get("procedure_step", ""))))
        and int(number[0]) in STEPS[day]
    ]
    with zipfile.ZipFile(PACKAGED / "sigma-windows.zip") as rules:
        texts = [rules.read(n).decode() for n in rules.namelist() if n.endswith(".yml")]
    files.MAX_UNPACKED = 4 * 1024**3  # day 2 is larger than the app accepts
    builder = CaseBuilder(SigmaDetector([*texts, *own_rules()]))
    with files.open_logs(recording) as logs:
        case = builder.build(read_logs(logs, builder.origins))

    planned = {technique for _, technique in steps}
    found = {parent(t) for t in case.techniques}
    print(f"{case.events:,} events, {case.flagged:,} flagged, {len(case.clues)} clues")
    print(f"alerts support each other: {case.supported}")
    print(f"planned techniques found: {len(planned & found)} of {len(planned)}")
    print(f"planned steps found: {sum(t in found for _, t in steps)} of {len(steps)}")
    print("techniques flagged but not planned:", len(found - planned))
    for name, technique in steps:
        if technique not in found:
            print("  missed:", technique, name)


if __name__ == "__main__":
    main()

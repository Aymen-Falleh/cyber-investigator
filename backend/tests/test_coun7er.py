import json

from cyberinv.knowledge.coun7er import read_coun7er

TEXT = """## Intended Outcome

Removing the *task* stops it.

## Risks

- Removing a task may stop a real job from running.

## Guidance

### Find the tasks

- Use the Schtasks command to list every task <https://a.test/x>.
- Second point that is left out of the short version.

### Remove them

- Delete the tasks that nobody recognises on the computer.

## References

- A page
"""


def test_reads_purpose_risk_steps_and_techniques(tmp_path):
    item = {"id": "CM1", "name": "Remove Tasks ", "subtype": "Examine, Disable", "content": TEXT,
            "revoked": None, "deprecated": None, 
            "techniques": [{"tech_id": "T1053.005"}]}  # fmt: skip
    path = tmp_path / "c.json"
    path.write_text(json.dumps({"items": [item, {**item, "id": "CM2", "revoked": True}]}))
    found = read_coun7er(path)
    [node] = found.nodes.values()
    assert node.description == "Removing the task stops it."
    assert node.extra["risk"] == "Removing a task may stop a real job from running."
    assert node.extra["steps"] == [
        "Find the tasks: Use the Schtasks command to list every task",
        "Remove them: Delete the tasks that nobody recognises on the computer.",
    ]
    [edge] = found.edges
    assert (edge.start, edge.kind, edge.end) == ("CM1", "EVICTS", "T1053.005")

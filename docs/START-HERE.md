# Start here

A ten-minute tour for someone who has forgotten everything, or has never seen it.

## 1. See it (2 minutes)

```bash
cp .env.example .env        # set NEO4J_PASSWORD to any long random value; keys are optional
make up                     # http://localhost:8090
```

Watch the solved case "A hacked web shop". Then open its case file and click the line numbers: every sentence shows its proof.

## 2. The idea in five sentences

1. Rules, not AI, find suspicious lines in a log and number them as clues.
2. A graph of public knowledge connects clues to methods, groups, weaknesses and repairs.
3. A model decides what to look up next and writes the sentences.
4. Code checks every sentence against its proof, and drops those that do not hold.
5. Each step is sent as a message, and the web page turns the messages into a story.

## 3. Read the code in this order

| Read | To understand |
|---|---|
| `backend/src/cyberinv/investigate/story.py` | every message an investigation can send |
| `backend/src/cyberinv/desk.py` | how a case runs |
| `backend/src/cyberinv/investigate/agent.py` | the investigation itself |
| `backend/src/cyberinv/knowledge/queries.py` | what the graph is asked |
| `frontend/src/story/tale.ts` | how messages become scenes |
| `frontend/src/scene/` | how scenes are drawn |

Diagrams are in [architecture](architecture.md), the reasons for each choice in [decisions](decisions/).

## 4. Where to change what

| I want to | Change | Then |
|---|---|---|
| detect a new web attack | `detect/web.py` | add an attack and a harmless example to `tests/test_detect_web.py` |
| explain how to repair a weakness | `investigate/repairs.py` | its quote must stand on the cited page |
| support another log format | `intake/events.py` | add real lines to `tests/test_events.py` |
| add a "how to get the log" guide | `frontend/src/guide/` | try the commands on a real system |
| use another model | `gemini_models` or `groq_models` in `config.py` | run `evals/answers.py` |
| update the knowledge | download the sources listed in `knowledge/build.py`, run it | run `evals/search.py` |
| record a solved case again | `python -m cyberinv.record` | then `demo/voice.py`, or its test fails |
| change the look | `DESIGN.md`, `frontend/src/app/globals.css`, `scene/colours.ts` | |

## 5. Commands

| Command | Does |
|---|---|
| `make up` / `make down` | start / stop, keeping the graph |
| `make check` | lint, types, tests and build, both sides at once |
| `make eval` | measure group matching and next steps again, without a key |
| `make smoke` | install from nothing, without keys, and solve one case. Needs port 8090 free |
| `make lab` | attack the deliberately weak shop and save `lab.log`, see [lab](../lab/README.md) |
| `docker compose logs app` | what the app says |

Something does not work: [troubleshooting](troubleshooting.md).

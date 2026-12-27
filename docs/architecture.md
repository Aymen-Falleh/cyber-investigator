# Architecture

Five diagrams, from the outside in. File names are relative to `backend/src/cyberinv/` or `frontend/src/`.

## 1. The whole system

```mermaid
flowchart LR
  U((Visitor)) -->|log files| APP
  subgraph Computer[Your computer, Docker]
    APP[app<br/>FastAPI + the web page]
    N4J[(neo4j<br/>graph, text and vector search)]
    SX[searxng<br/>optional web search]
    APP <--> N4J
    APP --> SX
  end
  APP -->|suspicious lines only,<br/>names replaced| LLM{{Gemini, then Groq}}
  SX --> WEB[Public web]
  APP -->|opens pages itself| WEB
```

Three containers. Without keys, without search, or without the graph the app still answers, and says what was missing.

## 2. From a log to a case, without AI

```mermaid
flowchart LR
  F[Upload] --> O[intake/files.py<br/>unpack safely] --> E[intake/events.py, evtx.py<br/>one shape for every format]
  E --> M[intake/merge.py<br/>order by time]
  M --> S[detect/sigma.py<br/>Windows rules] & W[detect/web.py<br/>web attacks] & L[detect/signin.py<br/>password guessing]
  S & W & L --> P[detect/processes.py<br/>which program started which]
  P --> C[investigate/case.py<br/>numbered clues, each with its lines]
```

Rules find the clues. A model never decides that a line is suspicious, so the same log always gives the same clues.

## 3. The investigator

`investigate/agent.py` is a small LangGraph state machine.

```mermaid
stateDiagram-v2
  [*] --> clues: number the evidence, replace private names
  clues --> report: nothing serious found
  clues --> theories: rank known groups by shared, uncommon methods
  theories --> check
  check --> check: the model picks the next lookup, within its budget
  check --> finish_checks
  finish_checks --> challenge: look for reasons against each group
  challenge --> report: write, then check every sentence
  report --> [*]
```

**How a sentence earns its place** (`board.py`, `agent.py`):

```mermaid
flowchart LR
  D[Model writes a sentence<br/>with proof ids] --> A{Do the ids exist?<br/>No group blamed, no link written?}
  A -- no --> X[Left out, and counted]
  A -- yes --> B{Another company's model:<br/>does the proof really say this?}
  B -- no --> R[One correction] --> B2{Holds now?}
  B2 -- no --> X
  B2 -- yes --> OK[Shown with its proof]
  B -- yes --> OK
```

Links always come from stored data or from pages the app opened itself. The model only sees and returns ids such as `E3` (a clue) or `S7` (a page).

## 4. The knowledge graph

```mermaid
flowchart LR
  G[Group] -- USES --> T[Technique]
  G -- USES --> S[Software] -- USES --> T
  C[Campaign] -- ATTRIBUTED_TO --> G
  R[Report<br/>CISA advisory] -- DESCRIBES --> T
  R -- ABOUT --> G
  T -- PART_OF --> T
  M[Mitigation] -- MITIGATES --> T
  D[Defence<br/>D3FEND] -- COUNTERS --> T
  K[Countermeasure<br/>COUN7ER] -- EVICTS --> T
  A[AttackPattern<br/>CAPEC] -- EXPLOITS --> W[Weakness<br/>CWE]
  V[Vulnerability<br/>KEV] -- HAS_WEAKNESS --> W
```

- Sentences from reports live **on the links**, with their page. Finding a sentence means finding the link, and the link leads to the answer. See [decision 9](decisions/0009-search.md).
- It ships as one file (`data/knowledge.json.gz`) with ready vectors. The first start loads it into Neo4j. Nobody needs a model or a download to build it.

**Why a graph and not only text search:** "which defence stops the most of these seven steps?", "which groups share the *uncommon* steps?" and "which official steps remove an intruder who did this?" are walks along links (`knowledge/queries.py`). No single document holds the answer.

## 5. One story, live or recorded

```mermaid
sequenceDiagram
  participant P as Web page
  participant A as FastAPI (main.py, desk.py)
  participant I as Investigator
  P->>A: POST /api/cases (files)
  A-->>P: case id
  P->>A: GET /api/cases/{id}/events
  A->>I: run in the background
  loop every step
    I-->>A: message (scene, clue, theory, check, claim …)
    A-->>P: the same message, numbered
  end
  Note over P: buildTale() turns messages into scenes,<br/>stars, links and captions
  P->>A: POST /api/cases/{id}/questions
  A-->>P: answer with proof
```

- `investigate/story.py` defines the messages, `story/messages.ts` mirrors them. A solved case is simply a saved list of these messages, so it replays without a key.
- `story/tale.ts` turns messages into a timeline. `story/clock.ts` holds one number, the time. Everything on screen follows from it, which is why pause, rewind and the frame-by-frame video work.
- If the connection breaks, the browser asks for everything after the last number it has.

## Safety

| Risk | Answer | Where |
|---|---|---|
| Private data reaches an AI provider | Names, addresses, hosts and secrets become aliases first | `intake/redact.py` |
| Instructions hidden in a log or web page | They are marked as data, tools only read, and every sentence is checked | `agent.py`, `tools.py` |
| A web page points to a private address | Addresses are checked on every redirect; size and time are limited | `investigate/web.py` |
| A tiny zip unpacks to a huge file | Limits on size and number of files | `intake/files.py` |
| Another website uses the app from your browser | Refused; ports only listen on this computer | `main.py`, `compose.yaml` |

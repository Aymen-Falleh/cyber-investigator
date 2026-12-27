<div align="center">

# CyberInvestigator

**"Was I hacked?" Give it your logs. It investigates on its own and shows you the proof.**

[![Checks](https://github.com/Aymen-Falleh/cyber-investigator/actions/workflows/ci.yml/badge.svg)](https://github.com/Aymen-Falleh/cyber-investigator/actions/workflows/ci.yml)

![Four computers, 196,081 log lines: the ordinary ones go dark, and the break-in appears as a trail of light](docs/media/demo.gif)

[Watch the one-minute film](docs/media/demo.mp4) · [Architecture](docs/architecture.md) · [Measurements](docs/evaluation.md) · [Start here](docs/START-HERE.md)

</div>

## The problem

After a break-in there are two piles. One is the log: hundreds of thousands of lines, almost all of them ordinary. The other is what the world knows: thousands of reports on methods, groups, weaknesses and repairs. The answer is a chain that runs through both, and no single document holds it.

CyberInvestigator follows that chain and answers four questions:

1. **What happened?** Each step in plain words, with the log line that proves it.
2. **What does it resemble?** Known groups that work this way, and the reasons against each. It never names a culprit.
3. **What may come next?** What to look for in case it was missed.
4. **What to do now?** Stop the damage, remove the intruder, repair the weakness, with links to official pages.

No log yet? It shows how to save one from Docker, Vercel, Nginx, Linux, Windows or Kubernetes, before the evidence disappears.

## Run it

You need Docker, about 2 GB of free memory, and nothing else.

```bash
git clone https://github.com/Aymen-Falleh/cyber-investigator.git && cd cyber-investigator
cp .env.example .env      # set NEO4J_PASSWORD to any long random value
make up                   # then open http://localhost:8090
```

Two solved cases play without any key. For your own logs, a free [Gemini](https://aistudio.google.com/apikey) or [Groq](https://console.groq.com/keys) key gives the full report. Without one you still get the clues, the proof and the repairs.

## How it works

```mermaid
flowchart LR
  L[Your logs] --> D[Rules find clues<br/>no AI] --> A[Investigator<br/>LangGraph]
  A <-->|walks the links| G[(Knowledge graph<br/>Neo4j)]
  A <-->|opens and quotes pages| W[Live web search]
  A <-->|private names replaced| M{{Gemini, then Groq}}
  A --> C[Every sentence is checked<br/>against its proof] --> S[3D story and case file]
```

- **Rules find, the model explains.** 2,240 public Sigma rules and our own web rules mark suspicious lines. The same log always gives the same clues.
- **The graph connects.** 5,600 items and 31,873 links from MITRE ATT&CK, D3FEND, CAPEC, CWE, CISA advisories and CISA's list of exploited weaknesses. Report sentences are stored *on the links*, so finding a sentence means finding what it leads to.
- **Nothing is said about your case without proof.** Code checks the evidence behind each sentence, then a second model, from another company when you set both keys, reads it next to its proof. What fails is corrected once or left out. General knowledge in answers may come from the model: it is checked by the second one, and marked when no source backs it. The model never writes a link.
- **The map is the investigation.** Each light is a log event and each beam a link that was really checked.

## Does the graph help?

| Question | Result |
|---|---|
| Finds the right attack method for a sentence, in the top five | **84%**, ordinary vector search 56% |
| The same on CISA's own reports, written by others | **62%**, ordinary vector search 45% |
| Known steps found in our own web lab, which the rules were also written with | 7 of 7, with no normal visitor accused |
| Planned methods found in an attack recording never seen before | 6 of 16: quiet steps look like daily work |
| Finds the attack in a small web log, against a model that gets the raw log | 7 of 7 steps, the model 6 of 7. The rules were written with this log |
| Answers general security questions, against the same model alone | **About the same, not better:** 26 of 30 new questions right, the model alone 28. The app adds sources that work to about half of its factual answers |
| Healthy Windows computers called hacked | 0 of 2, over 370,000 events |
| Real web servers called hacked | 0 of 2, over 61,000 requests |

How each number was measured, and where the app does badly: [evaluation](docs/evaluation.md).

## Limits

- It supports a professional response to a serious break-in. It does not replace one.
- A web log shows requests, not what happened inside the server. "No sign" never means "safe".
- What was tested, and what was not: [coverage](docs/coverage.md).
- Private names, addresses and passwords are replaced before a model sees them. No filter is perfect, and free AI plans may keep what they receive, so do not send logs with real secrets.
- It only defends: no scanning, no attacking, no blocking.

## Find your way

| | |
|---|---|
| [Start here](docs/START-HERE.md) | A ten-minute tour, and where to change what |
| [Architecture](docs/architecture.md) | Diagrams of every part |
| [Decisions](docs/decisions/) | Why it is built this way, and what was rejected |
| [Troubleshooting](docs/troubleshooting.md) | When something does not work |
| [Data sources](docs/data-sources.md) | Credits and licences |

## Licence

[MIT](LICENSE). The data and rules keep their own licences, listed in [data sources](docs/data-sources.md).

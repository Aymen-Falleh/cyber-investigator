# CyberInvestigator: plan from zero to demo

## Context

**Problem.** After a break-in, an analyst has thousands of log lines and hundreds of threat reports. The answer is a chain (log event → technique → group or tool → likely next step → defence) that no single document contains.

**Product.** Start with "was I hacked?" in plain words, or drop in a log file. If there are no logs yet, the app guides the user to save them. The system investigates alone: it filters noise, forms theories, looks for evidence for and against each, drops weak ones and writes a report where every claim links to a log line or a source. A cinematic 3D night map shows the investigation as it happens.

**A real example.** The APT29 day 1 recording holds **196,081 events from 4 computers in 33 minutes** (385 MB unzipped). Every case must answer four questions:
1. **What happened?** The few events that matter, in order.
2. **What does it resemble?** Known groups and tools, with evidence for and against.
3. **What might come next?** Likely next steps, and what to check in case we missed them.
4. **What do we do now?** Prioritised actions, each with links to trusted sources.

**Why Graph RAG.** Logs answer only part of question 1. The rest is spread across reports: one links a technique to a group, another links that group's tool to a later step, a third names the defence. Normal RAG finds similar text; the graph connects the chain, and that path is the explanation shown in 3D.

**Goal.** A system that is measured, documented, and runs anywhere with Docker.

### Decisions
| Topic | Decision |
|---|---|
| Problem | Investigate an incident: log file in, autonomous investigation |
| Look | Cinematic night map, restrained palette, no green "hacker" look |
| LLM | Gemini free tier, Groq free tier as fallback |
| Story | Told by a detective: captions always, optional locally generated voice for sample cases and the video, off by default |
| Hosting | Docker only |

### What we measured while planning
- ATT&CK has 176 groups with 4,849 group→technique links, most citing their source report.
- Hiding one report and matching its techniques to the remaining graph (426 cases) finds the right group **1st 21%, top 3 39%, top 5 49%** of the time. Random top 5 is 3%. This is the baseline to beat.
- **Consequence:** the app says "resembles", shows a shortlist and may answer "not enough evidence". It never declares who did it.
- This PC: 5.7 GB RAM, no GPU, slow connection. Target under 2.2 GB for the whole stack, with small images and compressed downloads.
- Third-party sites report roughly 20 requests/day on Gemini Flash, 500 on Flash-Lite and 100-1,000 on Groq. Real limits must be checked in both consoles or from response headers.

## The full journey: from "was I hacked?" to repaired

1. **Ask.** "I have a FastAPI container and I think I was attacked." The app asks at most three short questions: where it runs, what looked wrong, and when.
2. **Save the evidence first.** It gives exact steps for that platform, most urgent first, and warns what destroys evidence (removing the container, redeploying, waiting).
3. **Check the logs.** It confirms the format, time range and gaps, and says which other log would help and why.
4. **Investigate.** The autonomous investigation and the 3D story.
5. **Answer.** "Yes", "probably", "no sign in these logs" or "not enough evidence". It never says "you are safe".
6. **Explain.** The weakness used, how it works, similar reported attacks, the likely tool with its official docs, and what others did.
7. **Repair.** Contain, remove, fix the weakness, change exposed secrets, restore, then check the fix with new logs. Includes code or configuration examples where relevant.
8. **Follow up.** Free questions about the case, answered from the same evidence.

### Log guides in version 1
| Where it runs | What the guide covers |
|---|---|
| Docker / Compose, including FastAPI | Save `docker logs` with timestamps, container details and changed files *before* stopping or removing anything; proxy logs, because app logs alone may lack detail |
| Vercel | Runtime logs last **1 hour on Hobby, 1 day on Pro, 3 days on Enterprise**, and upgrading does not recover old ones. So: export now, then set up longer storage |
| Nginx, Apache, Caddy | Access and error logs, including rotated files |
| Linux server | Sign-in, system and audit logs |
| Windows | Security, PowerShell and Sysmon logs |
| Kubernetes, AWS, Cloudflare, other | Guide with official links; analysis is best effort and labelled that way |

Commands only read or copy, are explained in one line, come from official docs, carry a "checked on" date, and are run by the user. The app never asks for passwords or platform access. Docker, Nginx and Linux guides are tested for real; platforms without an account here are checked against docs only and marked so.

### What it can cover, honestly
No system knows every attack. We aim for wide knowledge and clear limits:
- **Wide knowledge:** ATT&CK (enterprise, cloud, containers), CAPEC attack patterns, CWE weaknesses, OWASP guidance, D3FEND, CISA advisories and KEV. NVD, OSV and GitHub advisories are looked up on demand.
- **Tested detection:** web attacks (injection, path traversal, web shells, password guessing, scanning, stolen sessions), container abuse, Linux and Windows intrusions.
- **Everything else:** live web research, with lower confidence shown. A public coverage page lists what is tested, partial or unknown.
- **All kinds of users:** a "plain language" and an "expert" view of the same facts.

### Live web research
- The agent searches when the graph lacks an answer, for recent attacks, or for tool docs and vendor fixes.
- Search uses a small self-hosted SearXNG container (no key, no fee). If search fails, the case continues and says so.
- It opens each page, extracts the exact quote and stores title, publisher, date and link. **A search snippet alone never counts as proof.**
- Sources are ranked: official and vendor, then known security teams, then other sites. Important claims from other sites need a second source.
- Answers follow the form: *a similar attack was reported in … [source]; this looks like tool … [docs]; they did … [source]; fix it by … [source]*. "Similar" never becomes "the same attacker".
- Web pages are untrusted: text only, no access to private addresses, size and time limits, hidden instructions ignored. Search queries contain no user names, hosts, IPs or secrets.

## Architecture

```mermaid
flowchart LR
  L[Log file] --> P[Parse + normalise] --> S[Sigma rules<br/>no AI]
  S --> R[Redact names, IPs] --> A[Investigator agent<br/>LangGraph]
  A <-->|read-only tools| N[(Neo4j<br/>graph + vectors + full text)]
  A <--> M{{Gemini → Groq}}
  A --> V[Claim checker<br/>no AI] --> O[Report]
  A <-->|redacted queries| Q[Web research<br/>SearXNG + page reader]
  A -.live events, SSE.-> W[3D night map]
  K[ATT&CK · CAPEC · CWE · OWASP<br/>D3FEND · CISA advisories · KEV] --> B[One-time build<br/>LLM extracts, quotes verified] --> N
```

```mermaid
stateDiagram-v2
  [*] --> Triage: group alerts into a timeline
  Triage --> Theorise: graph ranks candidates
  Triage --> Report: nothing suspicious
  Theorise --> Test: choose the most useful check
  Test --> Challenge: look for contradictions
  Challenge --> Test: budget left and still unclear
  Challenge --> Report: clear, or budget spent
  Report --> Verify: drop unsupported claims
  Verify --> [*]
```

| Part | Choice | Why |
|---|---|---|
| Graph, vector and text search | Neo4j Community | One database does all three; vector indexes work in Community |
| Backend | Python 3.12, FastAPI, SSE | Streams each investigation step |
| Agent | LangGraph | Explicit states, step limit, custom event streaming |
| Detection | pySigma `sigma.matching` + SigmaHQ rules | Evaluates rules directly on events in Python |
| Embeddings | Small ONNX model on CPU | Free, no quota, low memory |
| Frontend | Next.js, TypeScript, React Three Fiber | Static export served by FastAPI, so no extra Node container |
| Voice | Audio files generated once on this PC with a freely licensed voice | No voice service at run time |
| Containers | `neo4j`, `app`, small `searxng` | Fits this PC; the app works without search |

**Graph.** Nodes: `Group`, `Technique`, `Tactic`, `Software`, `Vulnerability`, `Mitigation`, `Weakness`, `AttackPattern`, `Report`, `Passage`. Case data (`Event`, `Finding`, `Theory`) stays separate from shared knowledge. Every knowledge edge stores its source; edges extracted by the LLM also store an exact quote, found again in the original text or rejected.

**Agent tools (all read-only):** `rank_groups`, `find_path`, `compare_theories`, `search_reports`, `get_log_events`, `next_likely_techniques`, `best_defences`, `find_weakness`, `search_web`, `read_page`. No free-form Cypher from the model.

### Retrieval: chosen by measurement
| Layer | What we compare |
|---|---|
| Embeddings | 3-4 models: small general (such as bge-small, gte-small), security-tuned (such as ATTACK-BERT), EmbeddingGemma; PurpleHound only if it fits in memory |
| What gets embedded | Plain text, or text enriched with graph context (name, tactic, aliases, neighbours) |
| Search | Keyword, vector, both combined (RRF), and each of those plus a graph walk (Personalized PageRank from the evidence) |
| Group matching | Current baseline, graph walk, graph embeddings (such as node2vec), and a combination; keep the complex one only if it wins |
| Reranking | On and off; one 2026 paper reports it can hurt multi-hop search |
| Paths | Rank by evidence strength and rarity, so popular techniques such as PowerShell do not dominate |

Choose on the tuning set, report once on the test set, and weigh accuracy against memory and speed. Graph calculations run in Python, so Neo4j needs no extra plugin.

### Recommendations with real links
- Each action says what to do, why it matters in *this* case, which steps it blocks, its priority (contain now, investigate next, prevent later) and its sources.
- Links come only from stored source data or pages the agent actually opened: ATT&CK techniques and mitigations, MITRE D3FEND, CISA advisories and KEV, NVD, vendor notices cited by them, and the Sigma rule that fired. **The model never writes a URL.**
- A link checker tests them during the build; dead links are replaced or removed.
- Each technique, group and tool has a "learn more" card in plain language with its sources.

**Limits:** at most 16 model calls, 12 tool steps and 5 web searches per case, prompts under about 6k tokens, all calls cached. If both providers fail, the case still finishes with a clearly labelled rules-and-graph report.

**Safety:**
- Log text is untrusted: it is treated as data, and prompt-injection attempts are part of the tests.
- Users, hosts and IPs are replaced by stable aliases before any model call; the UI says what is sent. Free-tier providers may keep or use submitted data, so the docs advise against sending real sensitive logs.
- Upload limits on size and type, and protection against zip bombs. Ports are bound to localhost.
- Defensive only: no scanning, exploit code or live blocking.

## The experience

A detective tells the story in chapters. Each line is short, plain and tied to its proof.

| Chapter | What the user sees | Example line (illustrative) |
|---|---|---|
| 1. The scene | A quiet dark field and one action: drop a log, or open a sample case | "Four computers. Thirty-three minutes." |
| 2. The clues | Every event is a point of light; harmless ones sink, the suspicious few start to beat | "Most of this is noise. These are not." |
| 3. The timeline | Clues link in order and tactics appear as regions of the map | "First they got in. Then they looked around." |
| 4. The suspects | Groups appear as constellations with threads to the evidence | "Three groups work like this." |
| 5. The contradiction | Packets test each link; a suspect flickers out and the reason stays visible | "This one doesn't fit. Here's why." |
| 6. The trail | The camera follows the strongest path, one hop at a time | "Follow the tool, and you find the next step." |
| 7. The case file | The four answers, unknowns, prioritised actions and links | "What we know. What we don't. What to do now." |

### The living graph
- **Heartbeat:** nodes pulse gently; stronger evidence gives a stronger, steadier beat.
- **Packets:** light travels along a link only when the agent checks it, then the target node lights up on arrival.
- **Meaning:** groups, techniques, tools, reports and defences differ in shape as well as colour. Confirmed stays lit, uncertain flickers, rejected dims.
- **Discovery:** nodes emerge from the dark when found; the full graph is never dumped on screen.
- **Immersion:** depth, fog, soft glow and slow camera drift. Panels float at the edges so the graph fills the screen.
- **Comfort:** no strobing, calm between beats, still version for reduced motion.

Rules: at most about 40 labelled nodes on screen, with more on request. Animations follow real agent events, never fake progress. Pause, skip, replay and free exploration always work. Clicking any link shows its proof. Reduced-motion mode, keyboard use and a plain list view are included. Quality adapts to the device.

## Checklist

Each milestone = branch → small commits → PR → green checks → merge. Update its docs in the same PR.

### 0. Foundations
- [ ] `git init`, private repo, MIT licence, `.gitignore`, `.env.example`; confirm `.env` is ignored
- [ ] Folders: `backend/`, `frontend/`, `data/`, `evals/`, `demo/`, `docs/`; `Makefile`, Compose, health checks
- [ ] CI with lint, types, backend tests, frontend tests and build as parallel jobs; secret scan
- [ ] Check real Gemini and Groq limits and pick current models
- **Done when:** `docker compose up` shows a healthy page and CI is green

### 1. Prove the risky parts first
- [ ] Run Sigma rules on APT29 day 1 and compare with the published attack steps: how many are detected, how much noise remains
- [ ] Extract 3 CISA advisories and check quality by hand
- [ ] 3D prototype with 100k points and 40 nodes on this PC
- **Gate:** if Sigma finds too little, add a few documented rules of our own, tuned on day 1 only. If 3D is slow, reduce points before design work starts

### 2. Knowledge graph
- [ ] Load ATT&CK and KEV; create constraints, vector and full-text indexes
- [ ] Extract about 40 CISA advisories with a fixed schema, quote check, entity merging and resumable cache
- [ ] Use CISA's inline technique tags as links directly; to score the model, hide both the inline tags and the ATT&CK table
- [ ] Run the retrieval comparison above and record the winner in `docs/decisions/`
- [ ] Load D3FEND, CAPEC, CWE and OWASP guidance; map weakness → attack → fix; run the link checker
- [ ] Save a versioned snapshot so a fresh install loads without any model call
- [ ] `docs/data-sources.md` with licences and required notices (ATT&CK, Sigma, Security-Datasets, CISA)
- **Done when:** a fresh install loads the graph and every extracted edge has a verified quote

### 3. Log intake
- [ ] Formats: Docker and app logs (FastAPI/Uvicorn, JSON lines), Nginx/Apache, Vercel export, Linux sign-in and audit logs, Windows JSON and EVTX
- [ ] "Was I hacked?" questions, log guides and evidence checks
- [ ] Web and container rules: mostly our own, based on OWASP guidance, plus the relevant Sigma rules; each with attack and harmless tests
- [ ] Stream large files instead of loading them whole
- [ ] Normalise, detect, deduplicate, redact and build the timeline
- [ ] Sample cases: APT29 day 1, APT29 day 2, APT3, and harmless Windows and web logs
- [ ] **Our own web lab:** a deliberately weak FastAPI container behind Nginx on an isolated local network, with 3-4 scripted attacks and known answers. Needed because the AIT dataset is non-commercial and 7+ GB, and Sigma has few web rules. Keep one attack unseen while writing rules, so the test is fair
- **Done when:** each sample gives a stable timeline and the harmless log raises no serious finding

### 4. Investigator agent
- [ ] States, tools, budgets, provider fallback, cache, claim checker
- [ ] Web research with source ranking, quote checks and safe page reading
- [ ] Repair plan and follow-up questions about the case
- [ ] Event stream contract shared by backend, frontend and recordings
- [ ] Record real runs, so sample cases replay without a key, labelled "recorded"
- **Done when:** all samples finish within budget, every claim has proof, all four questions are answered or marked unknown, every action has a working stored link, and failures of either provider are handled

### 5. Measurement
- [ ] Compare: model alone, vector RAG, graph ranking alone, full Graph RAG agent
- [ ] Held-out reports, split by group into tuning and test sets; report test results only
- [ ] Metrics: retrieval recall@k and nDCG, group top 1/3/5, claim support, attack steps found, correct "not enough evidence", calls and time per case
- [ ] Question set of about 60 across user types and attack types, including ones it should decline or answer "unknown"
- [ ] Check citations: does the page really support the sentence?
- [ ] Remove hints such as "APT29" from logs so the model cannot read the answer
- [ ] `docs/evaluation.md`, including weak results and the small number of full log cases
- **Done when:** results reproduce with one command. If Graph RAG does not beat vector RAG, improve it or say so plainly

### 6. The 3D experience
- [ ] Write `PRODUCT.md` and `DESIGN.md`: palette, type and motion rules
- [ ] Build the seven chapters, living graph, narrator captions, proof panel, "learn more" cards, explore mode and case file
- [ ] Generate and synchronise the optional voice; captions stay complete without it
- [ ] Empty, loading, error, quota-reached and no-WebGL states
- [ ] Accessibility, laptop and mobile layouts
- [ ] Design review, fix, and repeat until no major issue remains
- **Done when:** the story is clear without explanation, there are no console errors, and it stays smooth on this PC in Chrome (target 50+ fps, measured)

### 7. End-to-end testing
- [ ] Fresh clone in a new folder, follow only the README
- [ ] Personas: recruiter with 60 seconds, analyst who doubts everything, developer without API keys, worried FastAPI developer, Vercel user with no logs left, non-technical site owner
- [ ] Follow the Docker, Nginx and Linux log guides word for word on real local services
- [ ] Lab case: attack, investigate, apply the suggested fix, attack again, confirm it is blocked
- [ ] Try to break it: wrong file, empty file, huge file, hidden instructions in logs or web pages, search offline, quota reached, refresh mid-run, database restart
- [ ] Log each problem in `docs/qa-report.md`, fix, retest; repeat until a full round finds nothing serious
- [ ] Code review and security review, then fix real findings
- **Done when:** one complete clean round passes on the final build

### 8. Demo and launch
- [ ] 45-60 s video: hook (one line of text over falling points) → theories tested → the trail → proof click → result and real numbers → name; captions carry it, with the detective voice as optional sound
- [ ] Record the real app with a fixed-step demo clock, frame by frame, so it is smooth without a GPU; label shortened waiting
- [ ] MP4 with ffmpeg; 10-15 s README GIF with gifski, under 10 MB; review frames for legibility
- [ ] README: GIF, one-sentence problem, quick start, diagram, results, limits, credits
- [ ] Tag `v1.0.0`
- **Done when:** the README makes sense in 30 seconds

## Documentation for one year from now
- `README.md`: what, why, run it
- `docs/START-HERE.md`: 10-minute tour, common commands, where to change what
- `docs/architecture.md`: system, build, agent, event sequence and graph schema diagrams (Mermaid)
- `docs/decisions/`: one short page per major choice, including rejected options
- `docs/coverage.md`: tested, partial and unknown attacks and platforms
- `docs/evaluation.md`, `docs/data-sources.md`, `docs/qa-report.md`, `docs/troubleshooting.md`
- `docs/progress.md`: this checklist, kept current

## Verification
1. `make check`: lint, types, unit and integration tests, build
2. `make eval`: regenerates the numbers in `docs/evaluation.md` from cached calls
3. `make e2e`: Playwright runs the full journey on a sample case, plus error states
4. Fresh clone + `docker compose up`, with and without keys; measure memory, first start and frame rate
5. Live run with Gemini, then with Gemini disabled to prove the Groq fallback
6. Watch the final video and GIF in full before release

## Not in version 1
Accounts, live monitoring, automatic blocking or repair, direct connection to cloud accounts, tested Kubernetes/AWS/Cloudflare analysis, hosted version, naming a culprit. It supports, but does not replace, a professional response to a serious breach, and says so when a case looks serious.

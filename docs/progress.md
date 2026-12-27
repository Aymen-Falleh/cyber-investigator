# Progress

The live checklist. The reasoning behind it is in [plan.md](plan.md).

## Checklist

Each milestone = branch → small commits → PR → green checks → merge. Update its docs in the same PR.

### 0. Foundations
- [x] `git init`, private repo, MIT licence, `.gitignore`, `.env.example`; confirm `.env` is ignored
- [x] Folders: `backend/`, `frontend/`, `data/`, `evals/`, `demo/`, `docs/`; `Makefile`, Compose, health checks
- [x] CI with lint, types, backend tests, frontend tests and build as parallel jobs; secret scan
- [x] Check real Gemini and Groq limits and pick current models
- **Done when:** `docker compose up` shows a healthy page and CI is green

### 1. Prove the risky parts first
- [x] Run Sigma rules on APT29 day 1 and compare with the published attack steps: how many are detected, how much noise remains
- [x] Read CISA advisories: their experts tag the methods in the text, so code reads the tags and no model is needed
- [x] 3D prototype with 100k points and 40 nodes on this PC (196,081 points: 60 fps at 1440x810, integrated graphics)
- **Gate:** if Sigma finds too little, add a few documented rules of our own, tuned on day 1 only. If 3D is slow, reduce points before design work starts

### 2. Knowledge graph
- [x] Load ATT&CK and KEV; create constraints, vector and full-text indexes
- [x] 56 CISA advisories become 1,143 links, each with CISA's own sentence
- [x] Use CISA's inline technique tags as links directly. Scoring a model at this became unnecessary
- [x] Run the retrieval comparison and record the winner in [decision 9](decisions/0009-search.md)
- [x] Load D3FEND, CAPEC, CWE, COUN7ER and OWASP guidance; map weakness → attack → fix; check every link (129 dead pages replaced)
- [x] Save a versioned snapshot so a fresh install loads without any model call
- [x] `docs/data-sources.md` with licences and required notices (ATT&CK, Sigma, Security-Datasets, CISA)
- **Done when:** a fresh install loads the graph and every extracted edge has a verified quote

### 3. Log intake
- [x] Formats: Docker and app logs (FastAPI/Uvicorn, JSON lines), Nginx/Apache, Vercel export, Linux sign-in and audit logs, Windows JSON and EVTX  (AWS and Cloudflare exports left out)
- [x] "Was I hacked?" questions and log guides
- [x] Web and container rules: mostly our own, based on OWASP guidance, plus the relevant Sigma rules; each with attack and harmless tests
- [x] Stream large files instead of loading them whole
- [x] Normalise, detect, deduplicate, redact and build the timeline
- [x] Sample cases: APT29 day 1 and a web shop are in the app and get recorded again. APT29 day 2 and healthy computers are used as tests. APT3 left out: its recording is no longer published there
- [x] **Our own web lab:** a deliberately weak FastAPI container behind Nginx on an isolated local network, with 3-4 scripted attacks and known answers. Needed because the AIT dataset is non-commercial and 7+ GB, and Sigma has few web rules. Keep one attack unseen while writing rules, so the test is fair
- **Done when:** each sample gives a stable timeline and the harmless log raises no serious finding

### 4. Investigator agent
- [x] States, tools, budgets, provider fallback, cache, claim checker
- [x] Web research with source ranking, quote checks and safe page reading
- [x] Repair plan and follow-up questions about the case
- [x] Event stream contract shared by backend, frontend and recordings
- [x] Record real runs, so sample cases replay without a key, labelled "recorded"
- **Done when:** all samples finish within budget, every claim has proof, all four questions are answered or marked unknown, every action has a working stored link, and failures of either provider are handled

### 5. Measurement
- [x] Compare: model alone, vector RAG, the app. Four tries: the app is about as good as the model alone at general questions, not better, and finds one step more in a raw log
- [x] Held-out reports, split by group into tuning and test sets; report test results only
- [x] Metrics: retrieval, group top 1/3/5, claim support on the two recorded cases, attack steps found, "cannot tell" on healthy computers. Not measured: how many steps the program families add, and the cost of an average case
- [x] 60 questions across user types and attack types, including ones to decline or answer "unknown", and 30 new ones for the final test
- [x] Check citations: every sentence of the recorded cases read by hand next to its log lines
- [x] Hints such as "APT29" are not in what the model reads. The matching does not find the intended group on this log, and the evaluation says so
- [x] `docs/evaluation.md`, including weak results and the small number of full log cases
- **Done when:** results reproduce with one command. If Graph RAG does not beat vector RAG, improve it or say so plainly

### 6. The 3D experience
- [x] Write `PRODUCT.md` and `DESIGN.md`: palette, type and motion rules
- [x] Build the seven chapters, living graph, narrator captions, proof panel, "learn more" cards, explore mode and case file
- [x] Generate and synchronise the optional voice; captions stay complete without it
- [x] Empty, loading, error, quota-reached and no-WebGL states
- [x] Accessibility, laptop and mobile layouts (axe-core: 0 problems in ten states)
- [x] Design review by an outside reader, 17 faults fixed
- **Done when:** the story is clear without explanation, there are no console errors, and it stays smooth on this PC in Chrome (target 50+ fps; measured: 60 in both cases, without a slow frame in 45 s)

### 7. End-to-end testing
- [x] Fresh clone in a new folder, follow only the README. Runs on every change
- [x] Personas: recruiter with 60 seconds, analyst who doubts everything, developer without API keys, worried FastAPI developer, Vercel user with no logs left, non-technical site owner
- [x] Follow the Docker, Nginx and Linux log guides word for word on real local services
- [x] Lab case: attack, investigate, apply the suggested fix, attack again, confirm it is blocked
- [x] Try to break it: wrong file, empty file, huge file, hidden instructions in logs or web pages, search offline, quota reached, refresh mid-run, database restart
- [x] Log each problem in `docs/qa-report.md`, fix, retest; repeat until a full round finds nothing serious
- [x] Code review and security review, then fix real findings
- **Done when:** one complete clean round passes on the final build

### 8. Demo and launch
- [x] A one-minute film: the question → the noise goes out → the trail → the doubt → the proof → what to do
- [x] Record the real app with a fixed-step demo clock, frame by frame, so it is smooth without a GPU
- [x] MP4 with ffmpeg, 16 s README picture with gifski, under 10 MB; frames reviewed
- [x] README: GIF, one-sentence problem, quick start, diagram, results, limits, credits
- [ ] Tag `v1.0.0`
- **Done when:** the README makes sense in 30 seconds


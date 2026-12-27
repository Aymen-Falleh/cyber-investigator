# Progress

The live checklist. The reasoning behind it is in [plan.md](plan.md).

## Checklist

Each milestone = branch → small commits → PR → green checks → merge. Update its docs in the same PR.

### 0. Foundations
- [x] `git init`, private repo, MIT licence, `.gitignore`, `.env.example`; confirm `.env` is ignored
- [ ] Folders: `backend/`, `frontend/`, `data/`, `evals/`, `demo/`, `docs/`; `Makefile`, Compose, health checks
- [x] CI with lint, types, backend tests, frontend tests and build as parallel jobs; secret scan
- [ ] Check real Gemini and Groq limits and pick current models (Groq measured; Gemini pending)
- **Done when:** `docker compose up` shows a healthy page and CI is green

### 1. Prove the risky parts first
- [x] Run Sigma rules on APT29 day 1 and compare with the published attack steps: how many are detected, how much noise remains
- [ ] Extract 3 CISA advisories and check quality by hand
- [x] 3D prototype with 100k points and 40 nodes on this PC (196,081 points: 60 fps at 1440x810, integrated graphics)
- **Gate:** if Sigma finds too little, add a few documented rules of our own, tuned on day 1 only. If 3D is slow, reduce points before design work starts

### 2. Knowledge graph
- [ ] Load ATT&CK and KEV; create constraints, vector and full-text indexes (vector index pending)
- [ ] Extract about 40 CISA advisories with a fixed schema, quote check, entity merging and resumable cache
- [ ] Use CISA's inline technique tags as links directly; to score the model, hide both the inline tags and the ATT&CK table
- [ ] Run the retrieval comparison above and record the winner in `docs/decisions/`
- [ ] Load D3FEND, CAPEC, CWE and OWASP guidance; map weakness → attack → fix; run the link checker (loaded, plus CISA COUN7ER; OWASP and link checker pending)
- [x] Save a versioned snapshot so a fresh install loads without any model call
- [x] `docs/data-sources.md` with licences and required notices (ATT&CK, Sigma, Security-Datasets, CISA)
- **Done when:** a fresh install loads the graph and every extracted edge has a verified quote

### 3. Log intake
- [ ] Formats: Docker and app logs (FastAPI/Uvicorn, JSON lines), Nginx/Apache, Vercel export, Linux sign-in and audit logs, Windows JSON and EVTX  (AWS and Cloudflare exports left out)
- [x] "Was I hacked?" questions and log guides
- [ ] Web and container rules: mostly our own, based on OWASP guidance, plus the relevant Sigma rules; each with attack and harmless tests
- [x] Stream large files instead of loading them whole
- [x] Normalise, detect, deduplicate, redact and build the timeline
- [ ] Sample cases: APT29 day 1, APT29 day 2, APT3, and harmless Windows and web logs
- [ ] **Our own web lab:** a deliberately weak FastAPI container behind Nginx on an isolated local network, with 3-4 scripted attacks and known answers. Needed because the AIT dataset is non-commercial and 7+ GB, and Sigma has few web rules. Keep one attack unseen while writing rules, so the test is fair
- **Done when:** each sample gives a stable timeline and the harmless log raises no serious finding

### 4. Investigator agent
- [x] States, tools, budgets, provider fallback, cache, claim checker
- [x] Web research with source ranking, quote checks and safe page reading
- [ ] Repair plan and follow-up questions about the case (repair plan done; questions pending)
- [x] Event stream contract shared by backend, frontend and recordings
- [x] Record real runs, so sample cases replay without a key, labelled "recorded"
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
- [x] Write `PRODUCT.md` and `DESIGN.md`: palette, type and motion rules
- [ ] Build the seven chapters, living graph, narrator captions, proof panel, "learn more" cards, explore mode and case file ("learn more" cards pending)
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


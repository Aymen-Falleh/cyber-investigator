# The lab

A small shop that is weak on purpose, so the investigator can be tested on a real break-in with
known answers. **Never put it on a network that others can reach.** The lab publishes no port, and
its network has no way out.

```mermaid
flowchart LR
  V[visitors.py<br/>normal traffic] --> N[Nginx] --> A[FastAPI shop]
  X[intruder.py<br/>the staged attack] --> N
  N & A --> L[docker compose logs]
  L --> C[CyberInvestigator]
```

```sh
docker compose -f lab/compose.yaml up --build --detach shop proxy
docker compose -f lab/compose.yaml run --rm visitors
docker compose -f lab/compose.yaml run --rm intruder
docker compose -f lab/compose.yaml logs --timestamps --no-color shop proxy > lab.log
docker compose -f lab/compose.yaml down
```

Give `lab.log` to the app. The true story is in [answers.md](answers.md).

To check the repair, start the shop again with `FIXED=1` in front of the first command and run the
intruder once more. Every attack should now fail.

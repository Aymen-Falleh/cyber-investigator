#!/usr/bin/env bash
# Installs the app like a new user, without any key, and sends it a real attack log.
# Usage: demo/smoke.sh   (needs Docker, and port 8090 free)
set -euo pipefail
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=cyber-smoke NEO4J_PASSWORD=smoke-test-only
export GEMINI_API_KEY=
export GROQ_API_KEY=
app=http://127.0.0.1:${PORT:-8090}
trap 'docker compose down --volumes >/dev/null 2>&1' EXIT

docker compose up --detach --build --wait
for _ in $(seq 90); do
  curl -sf "$app/api/health" | grep -q '"status":"ok"' && break
  sleep 2
done
curl -sf "$app/api/health" | tee /dev/stderr | grep -q '"status":"ok"'

case=$(curl -sf -F "file=@backend/tests/data/lab.log.gz" "$app/api/cases" | sed 's/.*"id":"\([^"]*\)".*/\1/')
story=$(curl -sf --max-time 180 "$app/api/cases/$case/events")
check() { grep -q "$2" <<<"$3" && echo "ok: $1" || { echo "MISSING: $1"; docker compose logs app | tail -40; exit 1; }; }
check "the break-in is found" '"answer":"probably"' "$story"
check "a repair is given" '"type":"repair"' "$story"
check "methods are explained" 'Exploit Public-Facing' "$(curl -sf "$app/api/about/T1190")"
docker compose exec -T app sh -c "touch data/x && rm data/x" && echo "ok: answers can be kept"
check "the page is served" 'CyberInvestigator' "$(curl -sf "$app/")"
problems=$(docker compose logs app 2>&1 | grep -E "WARNING|ERROR|Traceback|telemetry|No embedding model" || true)
[ -z "$problems" ] || { echo "$problems"; exit 1; }
echo "The fresh install works."

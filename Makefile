LAB = docker compose -f lab/compose.yaml

.PHONY: up down lab smoke eval check check-backend check-frontend

up:            ## Build and start everything
	docker compose up -d --build --wait

down:          ## Stop, keeping the graph
	docker compose down

lab:           ## Attack our own weak shop on a closed network and save lab.log
	$(LAB) up --build --detach --wait shop proxy
	$(LAB) run --rm visitors
	$(LAB) run --rm intruder
	$(LAB) logs --timestamps --no-color shop proxy > lab.log
	$(LAB) down

smoke:         ## Install from nothing, without keys, and solve one case
	bash demo/smoke.sh

eval:          ## Measure again what needs no key, no download and no database
	cd backend && for name in group_ranking next_steps naming_odds; do \
		echo "== $$name" && uv run python ../evals/$$name.py || exit 1; done

check:         ## All checks, both sides at once
	@$(MAKE) -j2 check-backend check-frontend

check-backend:
	cd backend && uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q -m "not integration"

check-frontend:
	cd frontend && npm run lint && npx --no-install tsc --noEmit && npm test && npm run build

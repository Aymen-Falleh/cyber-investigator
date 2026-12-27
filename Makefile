.PHONY: up down check check-backend check-frontend

up:            ## Build and start everything
	docker compose up -d --build --wait

down:          ## Stop, keeping the graph
	docker compose down

check:         ## All checks, both sides at once
	@$(MAKE) -j2 check-backend check-frontend

check-backend:
	cd backend && uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest -q -m "not integration"

check-frontend:
	cd frontend && npm run lint && npx --no-install tsc --noEmit && npm test && npm run build

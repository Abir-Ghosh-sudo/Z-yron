.PHONY: install api test lint format compose-up compose-down db-migrate db-migrate-check

install:
	uv sync --extra dev --frozen

api:
	PYTHONPATH=apps/api uv run uvicorn zyron_api.main:app --reload --app-dir apps/api

test:
	PYTHONPATH=apps/api uv run pytest -q

lint:
	uv run ruff check .

format:
	uv run ruff format .

db-migrate:
	PYTHONPATH=apps/api uv run python -m zyron_api.persistence.migrations

db-migrate-check:
	PYTHONPATH=apps/api uv run python -m zyron_api.persistence.migrations --check

compose-up:
	docker compose up --build

compose-down:
	docker compose down

.PHONY: install api test lint format compose-up compose-down
install:
	uv sync --extra dev
api:
	uv run uvicorn zyron_api.main:app --reload --app-dir apps/api
test:
	uv run pytest
lint:
	uv run ruff check .
format:
	uv run ruff format .
compose-up:
	docker compose up --build
compose-down:
	docker compose down

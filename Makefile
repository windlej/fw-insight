SHELL := /bin/bash
.PHONY: install dev run serve seed test lint format typecheck check web-build \
        docker-build docker-up docker-down docker clean

# Use the project venv when present, so targets work without activating it.
PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

# macOS + Homebrew: let WeasyPrint find Pango for PDF export.
ifeq ($(shell uname),Darwin)
  ifneq ($(wildcard /opt/homebrew/lib),)
    export DYLD_FALLBACK_LIBRARY_PATH := /opt/homebrew/lib:$(DYLD_FALLBACK_LIBRARY_PATH)
  endif
endif

install:  ## Create .venv and install Python + web dependencies
	test -d .venv || python3 -m venv .venv
	.venv/bin/pip install -e ".[dev]"
	cd web && npm ci

dev: install  ## Alias kept for older docs

run:  ## Dev mode: API on :8000 with reload + Vite UI on :5173
	@echo "UI:  http://localhost:5173   API: http://localhost:8000/docs"
	trap 'kill 0' EXIT; \
	$(PYTHON) -m uvicorn api.main:app --port 8000 --reload & \
	(cd web && npm run dev -- --port 5173) & \
	wait

serve: web-build  ## Production-style single server on :8080 with the built UI
	$(PYTHON) -m cli.main serve --port 8080

seed:  ## Load all sample configs into the local database
	$(PYTHON) scripts/seed_fixtures.py

test:
	$(PYTHON) -m pytest -q

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

format:
	$(PYTHON) -m ruff check . --fix
	$(PYTHON) -m ruff format .

typecheck:
	$(PYTHON) -m mypy core/ parsers/ api/ cli/ report/

web-build:
	cd web && npm run build

check: lint typecheck test web-build  ## Everything CI runs (except Docker)

docker-build:
	docker compose build

docker-up:
	docker compose up

docker-down:
	docker compose down

docker: docker-build docker-up

clean:
	rm -rf *.egg-info dist build
	find . -path ./.venv -prune -o -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -path ./.venv -prune -o -type f -name "*.pyc" -delete
	cd web && rm -rf node_modules dist

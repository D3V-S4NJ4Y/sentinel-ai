# SENTINEL-AI Makefile
# ======================
# Common development and deployment commands.
#
# Usage:
#   make install      → Install all dependencies
#   make test         → Run all tests
#   make lint         → Run code quality checks
#   make run-demo     → Start system in demo mode
#   make run-api      → Start REST API server
#   make docker-build → Build Docker image
#   make k8s-deploy   → Deploy to Kubernetes
#   make verify       → Pre-flight system check

PYTHON := python
PIP    := pip
PYTEST := pytest
DOCKER := docker
KUBECTL:= kubectl

PROJECT_DIR := $(shell pwd)
DOCKER_TAG  := sentinel-ai:latest

.PHONY: help install install-dev test test-unit test-integration \
        lint format verify run-demo run-api run-live \
        docker-build docker-run k8s-deploy k8s-delete \
        import-artifacts export-model benchmark clean

# ── Default ───────────────────────────────────────────────────────────────────
help:
	@echo ""
	@echo "  SENTINEL-AI — Available Commands"
	@echo "  ================================="
	@echo "  install           Install production dependencies"
	@echo "  install-dev       Install + dev/test dependencies"
	@echo "  verify            Pre-flight system check"
	@echo "  import-artifacts  Import preprocessing artifacts"
	@echo "  export-model      Export trained Keras model"
	@echo "  run-demo          Run with simulated traffic (no root)"
	@echo "  run-api           Start REST API on port 8080"
	@echo "  run-live          Live capture + observe mode (needs root)"
	@echo "  run-defense       Live capture + ACTIVE blocking (needs root)"
	@echo "  test              Run all tests"
	@echo "  test-unit         Run unit tests only"
	@echo "  test-integration  Run integration tests only"
	@echo "  benchmark         Run inference benchmark"
	@echo "  lint              Run ruff + mypy"
	@echo "  format            Auto-format with black + isort"
	@echo "  docker-build      Build Docker image"
	@echo "  docker-run        Run Docker container (headless)"
	@echo "  k8s-deploy        Deploy to Kubernetes"
	@echo "  k8s-delete        Remove Kubernetes deployment"
	@echo "  clean             Remove caches and build artifacts"
	@echo ""

# ── Setup ─────────────────────────────────────────────────────────────────────
install:
	$(PIP) install -r requirements.txt

install-dev:
	$(PIP) install -r requirements.txt -r requirements-dev.txt

verify:
	$(PYTHON) scripts/verify_system.py

import-artifacts:
	$(PYTHON) scripts/import_artifacts.py

export-model:
	$(PYTHON) scripts/export_model.py

# ── Running ───────────────────────────────────────────────────────────────────
run-demo:
	$(PYTHON) main.py --demo

run-api:
	uvicorn sentinel_ai.api.app:app --host 0.0.0.0 --port 8080 --reload

run-live:
	sudo $(PYTHON) main.py

run-defense:
	sudo $(PYTHON) main.py --live-defense

run-headless:
	$(PYTHON) main.py --demo --headless

# ── Training ──────────────────────────────────────────────────────────────────
train:
	$(PYTHON) -m sentinel_ai.training.trainer

# ── Testing ───────────────────────────────────────────────────────────────────
test:
	$(PYTEST) tests/ -v --tb=short

test-unit:
	$(PYTEST) tests/unit/ -v --tb=short

test-integration:
	$(PYTEST) tests/integration/ -v --tb=short

test-cov:
	$(PYTEST) tests/ --cov=sentinel_ai --cov-report=html --cov-report=term

benchmark:
	$(PYTHON) scripts/benchmark.py --samples 300

# ── Code Quality ──────────────────────────────────────────────────────────────
lint:
	ruff check . --ignore E501,E402
	mypy sentinel_ai/ --ignore-missing-imports --no-strict-optional

format:
	black .
	isort .

# ── Docker ────────────────────────────────────────────────────────────────────
docker-build:
	$(DOCKER) build -t $(DOCKER_TAG) -f docker/Dockerfile .

docker-run:
	$(DOCKER) run --rm \
		--cap-add NET_ADMIN --cap-add NET_RAW \
		--network host \
		-v $(PROJECT_DIR)/models:/sentinel-ai/models:ro \
		-v $(PROJECT_DIR)/artifacts:/sentinel-ai/artifacts:ro \
		-v $(PROJECT_DIR)/logs:/sentinel-ai/logs \
		$(DOCKER_TAG) --headless

docker-api:
	$(DOCKER) run --rm -p 8080:8080 \
		-e SENTINEL_AUTH_DISABLED=true \
		$(DOCKER_TAG) python -m sentinel_ai.api.app

docker-compose-up:
	$(DOCKER) compose -f docker/docker-compose.yml up -d

docker-compose-down:
	$(DOCKER) compose -f docker/docker-compose.yml down

# ── Kubernetes ────────────────────────────────────────────────────────────────
k8s-deploy:
	$(KUBECTL) apply -f k8s/manifests.yaml
	$(KUBECTL) apply -f k8s/deployment.yaml

k8s-delete:
	$(KUBECTL) delete -f k8s/deployment.yaml --ignore-not-found
	$(KUBECTL) delete -f k8s/manifests.yaml --ignore-not-found

k8s-logs:
	$(KUBECTL) logs -n sentinel -l app=sentinel-ai -f

k8s-status:
	$(KUBECTL) get all -n sentinel

# ── Simulate (Lab Only) ───────────────────────────────────────────────────────
simulate-portscan:
	$(PYTHON) scripts/simulate_attack.py --target 127.0.0.1 --scenario portscan

simulate-ddos:
	$(PYTHON) scripts/simulate_attack.py --target 127.0.0.1 --scenario ddos

simulate-all:
	$(PYTHON) scripts/simulate_attack.py --target 127.0.0.1 --scenario all

# ── Clean ─────────────────────────────────────────────────────────────────────
clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	find . -name ".coverage" -delete 2>/dev/null || true
	rm -rf htmlcov/ .pytest_cache/ .mypy_cache/ dist/ build/ *.egg-info/
	@echo "Clean complete."

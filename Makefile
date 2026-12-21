.PHONY: install data train evaluate detect dashboard test lint format all clean

PY ?= python

install:          ## Install the package with dashboard and dev extras
	$(PY) -m pip install -e ".[dashboard,dev]"

data:             ## Generate synthetic normal + attack Syslog sessions
	bourseshield simulate

train:            ## Train the anomaly detector on normal traffic
	bourseshield train

evaluate:         ## Measure detection quality against the ground truth
	@mkdir -p reports
	bourseshield evaluate --output reports/metrics.json

detect:           ## Scan the attacked session and export alerts
	bourseshield detect --logs data/logs_attacks.txt --output reports/alerts.csv

dashboard:        ## Launch the Streamlit SOC dashboard
	streamlit run src/bourseshield/dashboard.py

test:             ## Run the test suite with coverage
	$(PY) -m pytest --cov=bourseshield --cov-report=term-missing

lint:             ## Static checks
	ruff check src tests
	ruff format --check src tests

format:           ## Auto-format the code
	ruff format src tests
	ruff check --fix src tests

all: data train evaluate test

clean:
	rm -rf .pytest_cache .ruff_cache .coverage build dist src/*.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

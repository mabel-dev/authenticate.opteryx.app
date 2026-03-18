PYTHON := python
PIP := pip

lint: ## Run all linting tools
	@echo "Installing linting tools..."
	@$(PIP) install --quiet --upgrade pycln isort ruff
	@echo "Running Ruff checks..."
	@$(PYTHON) -m ruff check --fix --exit-zero
	@echo "Cleaning unused imports..."
	@$(PYTHON) -m pycln .
	@echo "Sorting imports..."
	@$(PYTHON) -m isort .
	@echo "Formatting code..."
	@$(PYTHON) -m ruff format $(SRC_DIR)
	@echo "Linting complete!"

test: ## Run all unit tests
	@$(PYTHON) -m pytest tests/ -v

test-quick: ## Run all unit tests without verbose output
	@$(PYTHON) -m pytest tests/ -q

test-refresh: ## Test refresh token flow
	@$(PYTHON) -m pytest tests/test_token_refresh.py -v

test-pat: ## Test PAT/client credentials
	@$(PYTHON) -m pytest tests/test_client_credentials.py -v

test-coverage: ## Run tests with coverage report
	@$(PYTHON) -m pytest tests/ --cov=app --cov-report=term-missing

update:
	@$(PYTHON) -m uv pip install --upgrade -r pyproject.toml
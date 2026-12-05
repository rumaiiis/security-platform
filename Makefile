.PHONY: install test lint clean demo

install:
	pip install -e .

test:
	python3 -m pytest tests/ -v

lint:
	python3 -m ruff check src/ tests/

clean:
	rm -rf build/ dist/ *.egg-info src/*.egg-info __pycache__ .pytest_cache
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true

demo:
	security-platform dashboard --demo -o dashboard.html
	@echo "Dashboard saved to dashboard.html"

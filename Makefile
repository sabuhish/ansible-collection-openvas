PYTHON ?= 3.12

.PHONY: install test units lint sanity clean

install:
	uv sync --python $(PYTHON)

test:
	uv run pytest

units:
	uv run ansible-test units --venv --python $(PYTHON)

lint:
	uv run ansible-test sanity --venv --python $(PYTHON) --test pep8 --test pylint --test validate-modules

sanity:
	uv run ansible-test sanity --venv --python $(PYTHON)

clean:
	rm -rf .venv tests/output .pytest_cache

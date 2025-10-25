.PHONY: deps build publish clean

venv: .venv
.venv:
	uv venv --allow-existing --system-site-packages

deps: venv
	uv sync --all-extras

lint:
	uv run ruff check .

build:
	uv build

publish: build
	uv publish
	uv run --with dnscrypt-proxy-logs-analyzer --no-project dnscrypt-proxy-logs-analyzer --version

clean:
	rm -rf .ruff_cache .venv dist *.egg-info uv.lock
	find . -name '__pycache__' -type d -exec rm -rf {} +

PORT ?= 8098
OWNER ?= owner@example.com

.PHONY: run test check lint fmt help

help:
	@echo "make run   - run on localhost:$(PORT), signing in without Google"
	@echo "make check - everything CI runs: rustfmt, clippy, tests"
	@echo "make lint  - cargo clippy, warnings as errors"
	@echo "make test  - cargo test"
	@echo "make fmt   - cargo fmt"

run:
	cargo run -- --addr 127.0.0.1:$(PORT) --internal-addr 127.0.0.1:8099 \
		--public-url http://localhost:$(PORT) --dev-login --owner-email $(OWNER) \
		--apps-file dev-apps.json

test:
	cargo test --locked

# Mirrors the CI workflow, so a green 'make check' locally means a green CI.
check:
	cargo fmt --check
	$(MAKE) lint
	$(MAKE) test

fmt:
	cargo fmt

lint:
	cargo clippy --locked --all-targets -- -D warnings

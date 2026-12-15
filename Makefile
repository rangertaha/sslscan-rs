# sslscan-rs: check the SSL/TLS setup of a server, like sslscan.
# Run `make` (or `make help`) to list targets.

CARGO ?= cargo
NAME ?= sslscan-rs
ASSETS ?= target/dist
# Set TARGET (e.g. x86_64-unknown-linux-musl) to build and package a static
# binary for that target instead of the host one.
TARGET ?=
# cargo's target directory, if CARGO_TARGET_DIR moves it.
TARGET_DIR ?= $(or $(CARGO_TARGET_DIR),target)

ifeq ($(TARGET),)
BIN := $(TARGET_DIR)/release/$(NAME)
TARGET_FLAG :=
else
BIN := $(TARGET_DIR)/$(TARGET)/release/$(NAME)
TARGET_FLAG := --target $(TARGET)
endif

.DEFAULT_GOAL := help
.PHONY: help build install assets test e2e cov fmt fmt-check lint check compare deb rpm docs clean

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Build the release binary (honours TARGET)
	$(CARGO) build --release --locked $(TARGET_FLAG)

install: ## Install sslscan-rs with cargo
	$(CARGO) install --path . --locked

assets: build ## Generate the man page and shell completions
	mkdir -p $(ASSETS)
	$(BIN) --man > $(ASSETS)/$(NAME).1
	$(BIN) --completions bash > $(ASSETS)/$(NAME).bash
	$(BIN) --completions zsh > $(ASSETS)/_$(NAME)
	$(BIN) --completions fish > $(ASSETS)/$(NAME).fish

test: ## Run the unit and integration tests
	$(CARGO) test --locked

e2e: ## Run the scans of local test servers on 127.0.0.1 and ::1
	$(CARGO) test --locked --test scan

cov: ## Show line coverage (needs cargo-llvm-cov)
	$(CARGO) llvm-cov --locked --summary-only

fmt: ## Format the code
	$(CARGO) fmt --all

fmt-check: ## Check formatting
	$(CARGO) fmt --all -- --check

lint: ## Run clippy with warnings as errors
	$(CARGO) clippy --all-targets --locked -- -D warnings

check: fmt-check lint test ## Run everything CI runs

compare: build ## Compare scans of local servers with the installed sslscan
	RS_BIN=$(BIN) bash scripts/compare.sh
	$(CARGO) test --locked --test compare -- --ignored

deb: assets ## Build the .deb package (honours TARGET)
	$(CARGO) deb --no-build --locked $(TARGET_FLAG)

rpm: assets ## Build the .rpm package (honours TARGET)
	$(CARGO) generate-rpm $(TARGET_FLAG)

docs: ## Write docs/coverage.json for the badge on the docs site
	pct="$$($(CARGO) llvm-cov --locked --summary-only --json \
		| python3 -c 'import json,sys; d=json.load(sys.stdin); print(round(d["data"][0]["totals"]["lines"]["percent"]))')"; \
	if [ "$$pct" -ge 90 ]; then color=brightgreen; elif [ "$$pct" -ge 80 ]; then color=green; elif [ "$$pct" -ge 70 ]; then color=yellowgreen; else color=yellow; fi; \
	printf '{"schemaVersion":1,"label":"coverage","message":"%s%%","color":"%s"}\n' "$$pct" "$$color" > docs/coverage.json

clean: ## Remove build output
	$(CARGO) clean
	rm -rf dist

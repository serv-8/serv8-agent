# SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
# SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
# SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
# SPDX-License-Identifier: Apache-2.0

# Makefile - serv8-agent (an independent service repo).
#
# This file is convenience, not necessity: the repo's own `cargo build` is
# self-sufficient. The group Makefile in ../serv8/ drives the fleet.

SHELL := /bin/bash
CARGO ?= cargo

# sqlx checked macros build against the committed offline cache: builds never
# connect. Regenerate with `make sqlx-prepare` against the live dev database.
sqlx_env = set -a; [ -f ../../.env ] && . ../../.env; set +a; export SQLX_OFFLINE=true

.PHONY: help build build-debug test lint fmt check sqlx-prepare clean openapi

help: ## Show this help
	@echo "serv8-agent/"
	@grep -E '^[a-z-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Release build
	$(sqlx_env) && $(CARGO) build --release

build-debug: ## Debug build
	$(sqlx_env) && $(CARGO) build

test: ## Run the test suite
	$(sqlx_env) && $(CARGO) test

lint: ## Clippy, warnings are errors
	$(sqlx_env) && $(CARGO) clippy --all-targets -- -D warnings

fmt: ## Format
	$(CARGO) fmt

check: ## Type-check every target
	$(sqlx_env) && $(CARGO) check --all-targets

sqlx-prepare: ## Regenerate the offline cache against the live dev database
	@set -e; $(sqlx_env) && unset SQLX_OFFLINE && $(CARGO) sqlx prepare

openapi: ## Print the OpenAPI document
	@$(sqlx_env) && $(CARGO) run --quiet -- --print-registration --section=openapi

clean: ## Remove build output
	$(CARGO) clean

.PHONY: check fmt clippy test test-real-aws-cli build install

# The gate: every check must pass before a PR. CI runs each target in
# .github/workflows/ci.yml, so a new one needs a step there too.
check: fmt clippy test

fmt:
	cargo fmt --check

clippy:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test

# Not part of the gate: checks that the real AWS CLI, which must be on PATH,
# still takes what hitch gives it and words its failures as hitch expects
# (ADR-026). Run it after an AWS CLI update. It uses no AWS account and no
# network.
test-real-aws-cli:
	cargo test --test real_aws_cli -- --ignored

# Not part of the gate.
build:
	cargo build --release --locked

install:
	cargo install --path . --locked

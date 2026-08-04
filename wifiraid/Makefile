.PHONY: check fmt clippy test live-test build clean

# Layer 1 + 2: pure logic and platform-mocked tests. Runs anywhere, no hardware.
check: fmt clippy test

fmt:
	cargo fmt --all --check

clippy:
	cargo clippy --all-targets --all-features -- -D warnings

test:
	cargo test

# Layer 1 + 2 + 3: adds live hardware tests. Requires root + a wireless adapter.
# Delegates to ../scripts/live-test.sh, which prompts for your sudo password and
# builds into a /tmp target dir so root never touches your project target/.
live-test:
	@../scripts/live-test.sh

build:
	cargo build --release

clean:
	cargo clean

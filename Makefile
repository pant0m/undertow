CARGO ?= $(shell [ -x "$(HOME)/.cargo/bin/cargo" ] && echo "$(HOME)/.cargo/bin/cargo" || echo cargo)

.PHONY: all build release clippy check-arch test test-unit test-fullstack test-e2e test-stress test-soak \
	package-client package-client-musl-x86_64 clean

all: build

build:
	$(CARGO) build -p undertow-server -p undertow-node

release:
	$(CARGO) build --release -p undertow-server -p undertow-node

clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

check-arch:
	$(CARGO) test -p undertow-server --test architecture_contracts

test: build
	$(CARGO) test --workspace -- --test-threads=4

test-unit:
	$(CARGO) test -p undertow-crypto -p undertow-protocol -p undertow-core -p undertow-transport

test-fullstack: build
	$(CARGO) test -p undertow-server --test architecture_contracts --test server_binary --test fullstack_tunnels --test fullstack_topology --test session_and_http --test all_protocols_live --test multiroot_and_daemon --test identity_security --test control_security --test authorization --test config_security --test audit_security --test protocol_interop --test client_packaging --test stress_resilience --test p1_resume_and_features -- --test-threads=4

test-e2e: release
	python3 scripts/e2e_full_matrix.py --skip-build

test-stress: release
	python3 scripts/stress_and_large_files.py --skip-build

test-soak: release
	python3 scripts/soak_and_multitier_large_files.py --skip-build

cross-windows-x64:
	$(CARGO) build --release --target x86_64-pc-windows-gnu -p undertow-server -p undertow-node

cross-musl-aarch64:
	bash scripts/cross_musl_docker.sh aarch64-unknown-linux-musl linux/arm64

cross-musl-x86_64:
	bash scripts/cross_musl_docker.sh x86_64-unknown-linux-musl linux/amd64

# Client release archives contain EXACTLY ONE executable (`undertow-node`), nothing else.
package-client:
	python3 scripts/package_client.py

package-client-musl-x86_64: cross-musl-x86_64
	python3 scripts/package_client.py --target x86_64-unknown-linux-musl --expect-static \
		--binary target/musl-x86_64-unknown-linux-musl/x86_64-unknown-linux-musl/release/undertow-node

clean:
	$(CARGO) clean

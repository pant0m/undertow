#!/usr/bin/env bash
# Cross-build static musl release binaries using official rust:*-alpine Docker images and
# smoke-run them inside a clean alpine container.
# Usage: cross_musl_docker.sh <musl-target> [linux-platform]
#   cross_musl_docker.sh aarch64-unknown-linux-musl linux/arm64
#   cross_musl_docker.sh x86_64-unknown-linux-musl linux/amd64

set -euo pipefail

TARGET="${1:?usage: cross_musl_docker.sh <musl-target> [linux-platform]}"
PLATFORM="${2:-}"
WS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_IMAGE="${RUST_IMAGE:-rust:1.94-alpine}"
ALPINE_IMAGE="${ALPINE_IMAGE:-alpine:3.20}"

if [[ -z "$PLATFORM" ]]; then
  case "$TARGET" in
    aarch64-unknown-linux-musl) PLATFORM="linux/arm64" ;;
    x86_64-unknown-linux-musl) PLATFORM="linux/amd64" ;;
    *) PLATFORM="linux/amd64" ;;
  esac
fi

OUTDIR="$WS/target/musl-$TARGET"
CARGO_REG="${CARGO_HOME:-$HOME/.cargo}/registry"
mkdir -p "$OUTDIR"

echo "[cross-musl] building $TARGET ($PLATFORM) via $RUST_IMAGE"
docker run --rm --platform "$PLATFORM" \
  -e CARGO_TARGET_DIR=/out \
  -v "$WS:/src:ro" \
  -v "$OUTDIR:/out" \
  -v "$CARGO_REG:/usr/local/cargo/registry:ro" \
  "$RUST_IMAGE" \
  sh -c "cd /src && cargo build --release --locked --offline -p undertow-node -p undertow-server --target $TARGET"

BIN_DIR="$OUTDIR/$TARGET/release"
ls -lh "$BIN_DIR/undertow-node" "$BIN_DIR/undertow-server"

echo "[cross-musl] running Alpine e2e handshake smoke test for $TARGET ($PLATFORM)"
docker run --rm --platform "$PLATFORM" \
  -v "$BIN_DIR:/b:ro" "$ALPINE_IMAGE" \
  sh -c '
    set -e
    /b/undertow-node -l 127.0.0.1:19876 -s cross-musl-s >/tmp/n_out 2>/tmp/n_err &
    NP=$!
    sleep 0.5
    set +e
    /b/undertow-server -c 127.0.0.1:19876 -s cross-musl-s --exec detail --exec topo --strict >/tmp/c_out 2>/tmp/c_err
    RC=$?
    set -e
    cat /tmp/c_out
    kill $NP 2>/dev/null || true
    [ "$RC" -eq 0 ] && grep -q "Connected nodes: 1" /tmp/c_out
  '

echo "[cross-musl] OK: $BIN_DIR"

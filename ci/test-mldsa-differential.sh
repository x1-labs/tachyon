#!/usr/bin/env bash
# ML-DSA differential tests: the consensus verify backend (AWS-LC, via
# x1-mldsa-verify) against RustCrypto `ml-dsa` on random, tampered, ACVP and
# Wycheproof inputs, at every parameter set. Runs twice on x86_64: once on the
# SIMD path AWS-LC picks on this CPU, once with every SIMD extension masked
# (AWS-LC's portable C ML-DSA). On other architectures (e.g. aarch64) the
# first run covers that architecture's AWS-LC code path.
#
# Optional aarch64 run on an x86_64 host: `ci/test-mldsa-differential.sh
# --aarch64-qemu` (or X1_MLDSA_DIFF_AARCH64_QEMU=1) cross-builds the same
# tests for aarch64-unknown-linux-gnu (AWS-LC's aarch64 build) and runs them
# under qemu-user. Needs the Rust target aarch64-unknown-linux-gnu,
# aarch64-linux-gnu-gcc (Debian: gcc-aarch64-linux-gnu, libc6-dev-arm64-cross)
# and qemu-aarch64 (Debian: qemu-user). The Buildkite step runs x86_64 only.
# Validated architectures: x86_64 (CI, dispatched and portable paths) and
# aarch64 under qemu-user (run locally for this release, see
# docs/mldsa/rollout.md). qemu emulates one aarch64 CPU model, so a run on
# real aarch64 hardware is still required before any ML-DSA gate is activated
# on a cluster with aarch64 validators.

set -eo pipefail
cd "$(dirname "$0")/.."

source ci/_
source ci/rust-version.sh stable

export RUST_BACKTRACE=1
export RUSTFLAGS="-D warnings"
# More random keys per parameter set than the default unit-test run.
export X1_MLDSA_DIFF_ITERS="${X1_MLDSA_DIFF_ITERS:-96}"

_ cargo test --locked --release -p x1-mldsa-verify --lib --tests -- --nocapture

if [[ $(uname -m) == x86_64 ]]; then
  OPENSSL_ia32cap='~0x0:~0xffffffffffffffff' X1_MLDSA_EXPECT_PORTABLE=1 \
    _ cargo test --locked --release -p x1-mldsa-verify --tests -- --nocapture
fi

if [[ ${1:-} == --aarch64-qemu || ${X1_MLDSA_DIFF_AARCH64_QEMU:-} == 1 ]]; then
  for tool in aarch64-linux-gnu-gcc qemu-aarch64; do
    command -v "$tool" >/dev/null || { echo "--aarch64-qemu needs $tool" >&2; exit 1; }
  done
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="qemu-aarch64 -L /usr/aarch64-linux-gnu"
  export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
  export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
  _ cargo test --locked --release --target aarch64-unknown-linux-gnu -p x1-mldsa-verify --lib --tests -- --nocapture
fi

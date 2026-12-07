#!/usr/bin/env bash
# ML-DSA differential tests: the consensus verify backend (AWS-LC, via
# x1-mldsa-verify) against RustCrypto `ml-dsa` on random, tampered, ACVP and
# Wycheproof inputs, at every parameter set. Runs twice on x86_64: once on the
# SIMD path AWS-LC picks on this CPU, once with every SIMD extension masked
# (AWS-LC's portable C ML-DSA). On other architectures (e.g. aarch64) the
# first run covers that architecture's AWS-LC code path.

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

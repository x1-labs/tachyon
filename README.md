# Tachyon

Tachyon is the validator client for the [X1](https://x1.xyz) blockchain. It is based on [Agave](https://github.com/anza-xyz/agave).

[![Release](https://img.shields.io/github/v/release/x1-labs/tachyon)](https://github.com/x1-labs/tachyon/releases/latest)

* [Documentation](https://docs.x1.xyz)
* [Which version to run](https://docs.x1.xyz/validating/network-upgrades)
* [Releases](https://github.com/x1-labs/tachyon/releases)
* [Report a security problem](SECURITY.md)

# Building

## **1. Install rustc, cargo and rustfmt.**

```bash
curl https://sh.rustup.rs -sSf | sh
source $HOME/.cargo/env
rustup component add rustfmt
```

The `rust-toolchain.toml` file pins a specific rust version and ensures that
cargo commands run with that version. Note that cargo will automatically install
the correct version if it is not already installed.

On Linux systems you may need to install libssl-dev, pkg-config, zlib1g-dev, protobuf etc.

On Ubuntu:
```bash
sudo apt-get update
sudo apt-get install libssl-dev libudev-dev pkg-config zlib1g-dev llvm clang cmake make libprotobuf-dev protobuf-compiler libclang-dev
```

On Fedora:
```bash
sudo dnf install openssl-devel systemd-devel pkg-config zlib-devel llvm clang cmake make protobuf-devel protobuf-compiler perl-core clang-devel
```

## **2. Download the source code.**

```bash
git clone https://github.com/x1-labs/tachyon.git
cd tachyon
```

To run a validator, check out [the version for your network](https://docs.x1.xyz/validating/network-upgrades):

```bash
git checkout <version>
```

## **3. Build.**

To run a validator, build with the release profile:

```bash
cargo build --release
./target/release/tachyon-validator --version
```

For development, `./cargo build` makes a debug build. It is **not suitable for running a testnet or mainnet validator**.

## **4. Allow XDP (Linux, v4.2 and newer).**

Tachyon sends shreds with XDP by default, and exits at startup if it isn't allowed to. Run this after every build:

```bash
sudo setcap 'cap_net_admin,cap_net_raw+eip' target/release/tachyon-validator
```

For XDP zero-copy mode (`--xdp-zero-copy`), it needs two more:

```bash
sudo setcap 'cap_net_admin,cap_net_raw,cap_bpf,cap_perfmon+eip' target/release/tachyon-validator
```

XDP also needs a higher locked memory limit. For that, for systemd, and for running without XDP, see [Tachyon v4.2](https://docs.x1.xyz/validating/network-upgrades/tachyon-v4.2).

# Testing

**Run the test suite:**

```bash
./cargo nextest run --profile ci --cargo-profile ci --config-file .config/nextest.toml
```

### Accessing the remote testnet cluster

* `testnet` - stable public cluster for development accessible via https://rpc.testnet.x1.xyz

# Benchmarking

First, install the nightly build of rustc. `cargo bench` requires the use of the
unstable features only available in the nightly build.

```bash
rustup install nightly
```

Run the benchmarks:

```bash
cargo +nightly bench
```

# Releases

Releases and their notes are on the [releases page](https://github.com/x1-labs/tachyon/releases).

# Code coverage

To generate code coverage statistics:

```bash
scripts/coverage.sh
open target/cov/lcov-local/index.html
```

Why coverage? While most see coverage as a code quality metric, we see it primarily as a developer
productivity metric. When a developer makes a change to the codebase, presumably it's a *solution* to
some problem.  Our unit-test suite is how we encode the set of *problems* the codebase solves. Running
the test suite should indicate that your change didn't *infringe* on anyone else's solutions. Adding a
test *protects* your solution from future changes. Say you don't understand why a line of code exists,
try deleting it and running the unit-tests. The nearest test failure should tell you what problem
was solved by that code. If no test fails, go ahead and submit a Pull Request that asks, "what
problem is solved by this code?" On the other hand, if a test does fail and you can think of a
better way to solve the same problem, a Pull Request with your solution would most certainly be
welcome! Likewise, if rewriting a test can better communicate what code it's protecting, please
send us that patch!

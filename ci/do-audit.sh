#!/usr/bin/env bash

set -e

here="$(dirname "$0")"
src_root="$(readlink -f "${here}/..")"

cd "${src_root}"

# `cargo-audit` doesn't give us a way to do this nicely, so hammer it is...
dep_tree_filter="grep -Ev '│|└|├|─'"

while [[ -n $1 ]]; do
  if [[ $1 = "--display-dependency-trees" ]]; then
    dep_tree_filter="cat"
    shift
  fi
done

default_cargo_audit_extra_args=(
  # Crate:     ed25519-dalek
  # Version:   1.0.1
  # Title:     Double Public Key Signing Function Oracle Attack on `ed25519-dalek`
  # Date:      2022-06-11
  # ID:        RUSTSEC-2022-0093
  # URL:       https://rustsec.org/advisories/RUSTSEC-2022-0093
  # Solution:  Upgrade to >=2
  --ignore RUSTSEC-2022-0093

  # Crate:     idna
  # Version:   0.1.5
  # Title:     `idna` accepts Punycode labels that do not produce any non-ASCII when decoded
  # Date:      2024-12-09
  # ID:        RUSTSEC-2024-0421
  # URL:       https://rustsec.org/advisories/RUSTSEC-2024-0421
  # Solution:  Upgrade to >=1.0.0
  # need to solve this dependant tree:
  # jsonrpc-core-client v18.0.0 -> jsonrpc-client-transports v18.0.0 -> url v1.7.2 -> idna v0.1.5
  --ignore RUSTSEC-2024-0421

  # Crate:     curve25519-dalek
  # Version:   3.2.1
  # Title:     Timing variability in `curve25519-dalek`'s `Scalar29::sub`/`Scalar52::sub`
  # Date:      2024-06-18
  # ID:        RUSTSEC-2024-0344
  # URL:       https://rustsec.org/advisories/RUSTSEC-2024-0344
  # Solution:  Upgrade to >=4.1.3
  --ignore RUSTSEC-2024-0344

  # Crate:     crypto-bigint
  # Version:   0.5.5
  # Title:     Multiple timing variability issues in operations intended to be constant-time
  # Date:      2026-10-23
  # ID:        RUSTSEC-2026-0387
  # URL:       https://rustsec.org/advisories/RUSTSEC-2026-0387
  # Solution:  Upgrade to >=0.7.6
  # Agave Ok:  only reached through k256 in solana-secp256k1-program and
  # solana-secp256k1-recover, which verify and recover over public data.
  # The fix needs those SDK crates to move to elliptic-curve 0.14.
  --ignore RUSTSEC-2026-0387

  # Crate:     tonic
  # Version:   0.9.2
  # Title:     Remotely exploitable Denial of Service in Tonic
  # Date:      2024-10-01
  # ID:        RUSTSEC-2024-0376
  # URL:       https://rustsec.org/advisories/RUSTSEC-2024-0376
  # Solution:  Upgrade to >=0.12.3
  --ignore RUSTSEC-2024-0376

  # Crate:     crossbeam-epoch
  # Version:   0.9.5
  # Title:     Invalid pointer dereference in fmt::Pointer impl for Atomic and Shared
  # Date:      2026-07-06
  # ID:        RUSTSEC-2026-0204
  # URL:       https://rustsec.org/advisories/RUSTSEC-2026-0204
  # Solution:  Upgrade to >=0.9.20
  # AGAVE OK:  patched via vendored anza-xyz/crossbeam fork (rev 153b4261), which reports 0.9.5
  --ignore RUSTSEC-2026-0204

  # Crate:     url
  # Version:   1.7.2
  # Title:     Stack overflow in `Url::origin()` on nested `blob:` URLs
  # Date:      2026-11-20
  # ID:        RUSTSEC-2026-0592
  # URL:       https://rustsec.org/advisories/RUSTSEC-2026-0592
  # Solution:  Upgrade to >=2.5.9
  # Tachyon Ok: url 2.x is on 2.5.9. 1.7.2 is only reached through
  # jsonrpc-client-transports 18.0.0 (archived, no newer release). Tachyon never
  # calls `Url::origin` or `url::quirks::origin`, and clippy.toml disallows both.
  --ignore RUSTSEC-2026-0592

  # Crate:     curve25519-dalek
  # Version:   3.2.0, 4.1.3
  # Title:     Scalar Multiplication Arithmetic Bug in AVX-512 Backend
  # Date:      2026-11-29
  # ID:        RUSTSEC-2026-0620
  # URL:       https://rustsec.org/advisories/RUSTSEC-2026-0620
  # Solution:  Upgrade to >=5.1.0
  # Tachyon Ok: only the AVX-512 backend is affected. 4.1.3 selects it only when
  # built with a nightly toolchain, and release builds use the stable toolchain
  # pinned in rust-toolchain.toml. 3.2.0 is built with `u64_backend`, not
  # `simd_backend`. 5.x is a major bump the SDK's 4.x pin does not allow.
  --ignore RUSTSEC-2026-0620
)

xtask_cargo_audit_extra_args=(
  # Crate:     rsa
  # Version:   0.9.10
  # Title:     Marvin Attack: potential key recovery through timing sidechannels
  # Date:      2023-11-22
  # ID:        RUSTSEC-2023-0071
  # URL:       https://rustsec.org/advisories/RUSTSEC-2023-0071
  # Severity:  5.9 (medium)
  # Solution:  No fixed upgrade is available!
  --ignore RUSTSEC-2023-0071

  # Crate:     crypto-bigint
  # Version:   0.5.5
  # Title:     Multiple timing variability issues in operations intended to be constant-time
  # Date:      2026-10-23
  # ID:        RUSTSEC-2026-0387
  # URL:       https://rustsec.org/advisories/RUSTSEC-2026-0387
  # Solution:  Upgrade to >=0.7.6
  # Tachyon Ok: reached through p256/p384 in jsonwebtoken (octocrab). xtask
  # is a CI tool that is not shipped, and no remote party can time it.
  # The fix needs jsonwebtoken to move to elliptic-curve 0.14.
  --ignore RUSTSEC-2026-0387

  # Crate:     curve25519-dalek
  # Version:   4.1.3
  # Title:     Scalar Multiplication Arithmetic Bug in AVX-512 Backend
  # Date:      2026-11-29
  # ID:        RUSTSEC-2026-0620
  # URL:       https://rustsec.org/advisories/RUSTSEC-2026-0620
  # Solution:  Upgrade to >=5.1.0
  # Tachyon Ok: reached through ed25519-dalek in jsonwebtoken (octocrab). xtask
  # is a CI tool that is not shipped and is built with the stable toolchain,
  # which never selects the affected AVX-512 backend.
  --ignore RUSTSEC-2026-0620
)

lock_files="$(git ls-files ':**Cargo.lock')"

for lock_file in $lock_files; do
  audit_extra_args=()
  case "$lock_file" in
  ci/xtask/Cargo.lock)
    audit_extra_args=("${xtask_cargo_audit_extra_args[@]}")
    ;;
  *)
    audit_extra_args=("${default_cargo_audit_extra_args[@]}")
    ;;
  esac

  echo "--- [$lock_file]: cargo audit ${audit_extra_args[*]}"

  set +e
  (
    cd "$(dirname "$lock_file")"
    cargo audit --color always "${audit_extra_args[@]}" </dev/null
  ) | $dep_tree_filter
  pipeline_status=("${PIPESTATUS[@]}")
  set -e

  exit_code="${pipeline_status[0]}"
  if [[ $exit_code -ne 0 ]]; then
    exit "$exit_code"
  fi
done

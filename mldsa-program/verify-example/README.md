# x1-mldsa-verify-example

Minimal SBF program that verifies ML-DSA signatures against a public key held
in an account, using the `sol_mldsa_verify` syscall (feature
`enable_mldsa_verify_syscall`). It is used by the runtime bank tests
(`runtime/src/bank/tests.rs`, `test_mldsa_verify_syscall_*`), which load the
checked-in builds:

| file | target | loaded by the tests under |
|---|---|---|
| `x1_mldsa_verify_example.so` | default SBPF (v0), `sol_mldsa_verify` imported as a relocated symbol | loader v2 |
| `x1_mldsa_verify_example_v3.so` | SBPF v3 (`--arch v3`), static syscall `call murmur3("sol_mldsa_verify")` | loader v3 (upgradeable) |

`test_mldsa_verify_example_elfs_declare_syscall` checks that the v3 build
contains the static syscall call: a build whose program declares the syscall
as a plain `extern "C"` symbol instead of through
`x1_mldsa_program::syscall::mldsa_verify` (`define_syscall!`) fails it, and
fails at runtime with "exceeded max BPF to BPF call depth".

Instructions (first data byte is the tag):

| tag | name | data | accounts |
|---|---|---|---|
| `0` | Register | `parameter_set (u8) \|\| public_key` | `[key_account (writable, signer, owned by this program, 8 + N bytes, unregistered)]` |
| `1` | Verify | `signature \|\| message` (empty context) | `[key_account (owned by this program)]` |
| `2` | Consume | any | none (logs the payload length; a stand-in consumer instruction) |

Verify fails with `Custom(code)`, where `code` is the `sol_mldsa_verify`
return code (`5` = invalid signature). The key account layout is documented in
`x1_mldsa_program::syscall`.

This is an example, not a wallet: a real consumer must bind the signed message
to its own state (nonce, action) and, for a hybrid policy, check the Ed25519
half via the instructions sysvar.

Rebuild (cargo-build-sbf 4.1.0, platform-tools v1.54, rustc 1.89; the output
is reproducible):

```sh
cd mldsa-program/verify-example
cargo-build-sbf --sbf-out-dir /tmp/v0 && cp /tmp/v0/x1_mldsa_verify_example.so .
cargo-build-sbf --arch v3 --sbf-out-dir /tmp/v3 \
  && cp /tmp/v3/x1_mldsa_verify_example.so x1_mldsa_verify_example_v3.so
```

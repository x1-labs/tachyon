# x1-mldsa-verify-example

Minimal SBF program that verifies ML-DSA signatures against a public key held
in an account, using the `sol_mldsa_verify` syscall (feature
`enable_mldsa_verify_syscall`). It is used by the runtime bank tests
(`runtime/src/bank/tests.rs`, `test_mldsa_verify_syscall_*`), which load the
checked-in `x1_mldsa_verify_example.so`.

Instructions (first data byte is the tag):

| tag | name | data | accounts |
|---|---|---|---|
| `0` | Register | `parameter_set (u8) \|\| public_key` | `[key_account (writable, owned by this program, 8 + N bytes, unregistered)]` |
| `1` | Verify | `signature \|\| message` (empty context) | `[key_account (owned by this program)]` |
| `2` | Consume | any | none (logs the payload length; a stand-in consumer instruction) |

Verify fails with `Custom(code)`, where `code` is the `sol_mldsa_verify`
return code (`5` = invalid signature). The key account layout is documented in
`x1_mldsa_program::syscall`.

This is an example, not a wallet: a real consumer must bind the signed message
to its own state (nonce, action) and, for a hybrid policy, check the Ed25519
half via the instructions sysvar.

Rebuild (platform-tools v1.54; the output is reproducible):

```sh
cd mldsa-program/verify-example
cargo-build-sbf --sbf-out-dir .
```

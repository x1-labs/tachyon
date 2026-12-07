# ML-DSA verify test vectors

Used by `tests/differential.rs`. Only signature-verification vectors are kept,
re-serialized as compact JSON (hex strings) with unused fields dropped; no
values were changed.

| File | Source | License |
|---|---|---|
| `acvp_sigver_external_pure.json` | NIST [ACVP-Server](https://github.com/usnistgov/ACVP-Server) @ `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json`: the `signatureInterface = external`, `preHash = pure` groups only (45 vectors: 15 per parameter set). `sk` dropped. | Public domain (US Government work; see the ACVP-Server `LICENSE`) |
| `wycheproof_mldsa_{44,65,87}_verify.json` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `main`, `testvectors_v1/mldsa_{44,65,87}_verify_test.json` (`MlDsaVerify`, 180 + 210 + 241 = 631 vectors). `publicKeyDer`, `notes` and `source` dropped. | Apache-2.0 |

The pure ML-DSA "external" interface with a context string is exactly what
the X1 precompile, the `sol_mldsa_verify` syscall and native-account signers
use; HashML-DSA (pre-hash) and the internal / external-mu interfaces are not
exposed by `x1-mldsa-verify` and their vectors are not included.

Pinned known-answer vectors for the AWS-LC start-up self-check
(`src/aws_lc.rs`, "Start-up checks"). Each `mldsa{44,65,87}.bin` is

    msg_valid (11) | msg_hints (32) | msg_norm (47) | pk_a | sig_valid | sig_hints | pk_b | sig_norm

with exact public key / signature sizes for the parameter set, all with an empty
context. They are byte-for-byte copies from `tests/data/wycheproof_mldsa_*_verify.json`
(C2SP Wycheproof, Apache-2.0; see `tests/data/README.md`):

| set | valid (`ValidSignature`, group 0) | `InvalidHintsEncoding` (group 0, same key) | `InfinityNormViolation` (own key) |
|---|---|---|---|
| 44 | tcId 1 | tcId 15 | tcId 81 |
| 65 | tcId 1 | tcId 16 | tcId 84 |
| 87 | tcId 1 | tcId 18 | tcId 77 |

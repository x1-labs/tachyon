//! ML-DSA (FIPS 204) signature verification precompile.
//!
//! See the `x1-mldsa-program` crate for the instruction layout, the program
//! id and the instruction builders. Summary:
//!
//! * pure ML-DSA (`ML-DSA.Verify`, FIPS 204 Algorithm 3), not HashML-DSA;
//! * optional FIPS 204 context string (0..=255 bytes, empty by default);
//! * ML-DSA-44 / ML-DSA-65 / ML-DSA-87 selected per signature by the
//!   parameter-set byte (44 / 65 / 87);
//! * 1..=8 signatures per instruction, every one must verify.
//!
//! Error mapping:
//!
//! | condition                                                   | error                        |
//! |-------------------------------------------------------------|------------------------------|
//! | data shorter than header/offsets, 0 or > 8 signatures,      | `InvalidInstructionDataSize` |
//! | non-zero header padding byte                                |                              |
//! | unknown parameter set, non-zero reserved byte,              | `InvalidDataOffsets`         |
//! | context longer than 255 bytes, instruction index out of     |                              |
//! | range, referenced bytes out of bounds                       |                              |
//! | malformed signature encoding or failed verification         | `InvalidSignature`           |
//!
//! All offsets records are parsed and bounds-checked before any signature is
//! verified, so malformed instructions are rejected without doing any
//! lattice arithmetic.
//!
//! Transaction size: only a single ML-DSA-44 verification fits in one
//! transaction, and only in a v1 transaction (4096 bytes, SIMD-0385); see the
//! `x1-mldsa-program` crate docs.

use {
    agave_feature_set::FeatureSet,
    ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
        VerifyingKey,
    },
    solana_precompile_error::PrecompileError,
    x1_mldsa_program::{
        CURRENT_INSTRUCTION_INDEX, MAX_CONTEXT_LEN, MAX_SIGNATURES_PER_INSTRUCTION,
        MlDsaParameterSet, MlDsaSignatureOffsets, SIGNATURE_OFFSETS_SERIALIZED_SIZE,
        SIGNATURE_OFFSETS_START,
    },
};

/// A fully bounds-checked signature verification request.
struct Request<'a> {
    parameter_set: MlDsaParameterSet,
    signature: &'a [u8],
    public_key: &'a [u8],
    message: &'a [u8],
    context: &'a [u8],
}

pub fn verify(
    data: &[u8],
    instruction_datas: &[&[u8]],
    _feature_set: &FeatureSet,
) -> Result<(), PrecompileError> {
    if data.len() < SIGNATURE_OFFSETS_START {
        return Err(PrecompileError::InvalidInstructionDataSize);
    }
    let num_signatures = data[0];
    if num_signatures == 0 || num_signatures > MAX_SIGNATURES_PER_INSTRUCTION {
        return Err(PrecompileError::InvalidInstructionDataSize);
    }
    if data[1] != 0 {
        return Err(PrecompileError::InvalidInstructionDataSize);
    }
    let num_signatures = usize::from(num_signatures);
    let expected_data_size = num_signatures
        .saturating_mul(SIGNATURE_OFFSETS_SERIALIZED_SIZE)
        .saturating_add(SIGNATURE_OFFSETS_START);
    if data.len() < expected_data_size {
        return Err(PrecompileError::InvalidInstructionDataSize);
    }

    // Pass 1: parse and bounds-check everything (cheap).
    let mut requests = Vec::with_capacity(num_signatures);
    for record in data[SIGNATURE_OFFSETS_START..expected_data_size]
        .chunks_exact(SIGNATURE_OFFSETS_SERIALIZED_SIZE)
    {
        let record: &[u8; SIGNATURE_OFFSETS_SERIALIZED_SIZE] = record
            .try_into()
            .map_err(|_| PrecompileError::InvalidInstructionDataSize)?;
        let offsets = MlDsaSignatureOffsets::from_bytes(record);
        requests.push(resolve(data, instruction_datas, &offsets)?);
    }

    // Pass 2: verify (expensive).
    for request in &requests {
        match request.parameter_set {
            MlDsaParameterSet::MlDsa44 => verify_one::<MlDsa44>(request)?,
            MlDsaParameterSet::MlDsa65 => verify_one::<MlDsa65>(request)?,
            MlDsaParameterSet::MlDsa87 => verify_one::<MlDsa87>(request)?,
        }
    }
    Ok(())
}

fn resolve<'a>(
    data: &'a [u8],
    instruction_datas: &'a [&'a [u8]],
    offsets: &MlDsaSignatureOffsets,
) -> Result<Request<'a>, PrecompileError> {
    let parameter_set = MlDsaParameterSet::from_u8(offsets.parameter_set)
        .ok_or(PrecompileError::InvalidDataOffsets)?;
    if offsets.reserved != 0 {
        return Err(PrecompileError::InvalidDataOffsets);
    }
    let context_size = usize::from(offsets.context_size);
    if context_size > MAX_CONTEXT_LEN {
        return Err(PrecompileError::InvalidDataOffsets);
    }

    let signature = get_data_slice(
        data,
        instruction_datas,
        offsets.signature_instruction_index,
        offsets.signature_offset,
        parameter_set.signature_size(),
    )?;
    let public_key = get_data_slice(
        data,
        instruction_datas,
        offsets.public_key_instruction_index,
        offsets.public_key_offset,
        parameter_set.public_key_size(),
    )?;
    let message = get_data_slice(
        data,
        instruction_datas,
        offsets.message_instruction_index,
        offsets.message_data_offset,
        usize::from(offsets.message_data_size),
    )?;
    let context = get_data_slice(
        data,
        instruction_datas,
        offsets.context_instruction_index,
        offsets.context_offset,
        context_size,
    )?;

    Ok(Request {
        parameter_set,
        signature,
        public_key,
        message,
        context,
    })
}

fn verify_one<P: MlDsaParams>(request: &Request) -> Result<(), PrecompileError> {
    // Every byte string of the right length is a valid encoded ML-DSA public
    // key (pkDecode cannot fail), so only the length can be wrong here, and
    // the length was already fixed by `resolve`.
    let public_key = EncodedVerifyingKey::<P>::try_from(request.public_key)
        .map_err(|_| PrecompileError::InvalidPublicKey)?;
    let verifying_key = VerifyingKey::<P>::decode(&public_key);

    // sigDecode rejects malformed hints and out-of-range `z`.
    let signature = EncodedSignature::<P>::try_from(request.signature)
        .map_err(|_| PrecompileError::InvalidSignature)?;
    let signature = Signature::<P>::decode(&signature).ok_or(PrecompileError::InvalidSignature)?;

    if verifying_key.verify_with_context(request.message, request.context, &signature) {
        Ok(())
    } else {
        Err(PrecompileError::InvalidSignature)
    }
}

fn get_data_slice<'a>(
    data: &'a [u8],
    instruction_datas: &'a [&'a [u8]],
    instruction_index: u16,
    offset_start: u16,
    size: usize,
) -> Result<&'a [u8], PrecompileError> {
    let instruction = if instruction_index == CURRENT_INSTRUCTION_INDEX {
        data
    } else {
        instruction_datas
            .get(usize::from(instruction_index))
            .copied()
            .ok_or(PrecompileError::InvalidDataOffsets)?
    };

    let start = usize::from(offset_start);
    let end = start.saturating_add(size);
    instruction
        .get(start..end)
        .ok_or(PrecompileError::InvalidDataOffsets)
}

#[cfg(test)]
pub mod tests {
    use {
        super::*,
        crate::test_verify_with_alignment,
        ml_dsa::{KeyExport, Signer, SigningKey},
        x1_mldsa_program::{
            DATA_START, id, new_mldsa_instruction_with_signature, offsets_to_mldsa_instruction,
        },
    };

    const SEED: [u8; 32] = [7u8; 32];

    /// Deterministic keypair + deterministic (hedging disabled) signature.
    fn sign<P: MlDsaParams>(seed: &[u8; 32], message: &[u8], context: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let signing_key = SigningKey::<P>::from_seed(&(*seed).into());
        let public_key = signing_key.as_ref().to_bytes().to_vec();
        let signature = signing_key
            .expanded_key()
            .sign_deterministic(message, context)
            .unwrap()
            .encode()
            .to_vec();
        (public_key, signature)
    }

    fn sign_set(
        parameter_set: MlDsaParameterSet,
        message: &[u8],
        context: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        match parameter_set {
            MlDsaParameterSet::MlDsa44 => sign::<MlDsa44>(&SEED, message, context),
            MlDsaParameterSet::MlDsa65 => sign::<MlDsa65>(&SEED, message, context),
            MlDsaParameterSet::MlDsa87 => sign::<MlDsa87>(&SEED, message, context),
        }
    }

    fn run(data: &[u8], instruction_datas: &[&[u8]]) -> Result<(), PrecompileError> {
        test_verify_with_alignment(verify, data, instruction_datas, &FeatureSet::all_enabled())
    }

    fn single(
        parameter_set: MlDsaParameterSet,
        message: &[u8],
        context: &[u8],
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (pk, sig) = sign_set(parameter_set, message, context);
        let ix = new_mldsa_instruction_with_signature(parameter_set, message, &sig, &pk, context)
            .unwrap();
        (ix.data, pk, sig)
    }

    fn header_offsets(data: &[u8]) -> MlDsaSignatureOffsets {
        MlDsaSignatureOffsets::from_bytes(data[2..DATA_START].try_into().unwrap())
    }

    fn with_offsets(data: &[u8], offsets: &MlDsaSignatureOffsets) -> Vec<u8> {
        let mut data = data.to_vec();
        data[2..DATA_START].copy_from_slice(&offsets.to_bytes());
        data
    }

    /// NIST ACVP ML-DSA keyGen vectors: seed -> public key. Pins the
    /// dependency's key expansion, which verification relies on.
    #[test]
    fn test_acvp_keygen_vectors() {
        fn keygen<P: MlDsaParams>(seed: &[u8]) -> Vec<u8> {
            let seed: [u8; 32] = seed.try_into().unwrap();
            SigningKey::<P>::from_seed(&seed.into())
                .as_ref()
                .to_bytes()
                .to_vec()
        }
        let text = include_str!("../test-vectors/mldsa_acvp_keygen.txt");
        let mut lines = text.lines().filter(|l| !l.starts_with('#'));
        let mut count = 0;
        while let Some(head) = lines.next() {
            let seed = hex::decode(lines.next().unwrap().strip_prefix("seed=").unwrap()).unwrap();
            let pk = hex::decode(lines.next().unwrap().strip_prefix("pk=").unwrap()).unwrap();
            let set: u8 = head.split(' ').nth(1).unwrap()[4..].parse().unwrap();
            let derived = match MlDsaParameterSet::from_u8(set).unwrap() {
                MlDsaParameterSet::MlDsa44 => keygen::<MlDsa44>(&seed),
                MlDsaParameterSet::MlDsa65 => keygen::<MlDsa65>(&seed),
                MlDsaParameterSet::MlDsa87 => keygen::<MlDsa87>(&seed),
            };
            assert_eq!(derived, pk, "{head}");
            count += 1;
        }
        assert_eq!(count, 3);
    }

    /// NIST ACVP ML-DSA sigVer vectors (pure, external interface, with context).
    #[test]
    fn test_acvp_sigver_vectors() {
        let text = include_str!("../test-vectors/mldsa_acvp_sigver.txt");
        let mut lines = text.lines().filter(|l| !l.starts_with('#'));
        let mut count = 0;
        let mut passed = 0;
        while let Some(head) = lines.next() {
            let mut field = |name: &str| {
                let line = lines.next().unwrap();
                let (k, v) = line.split_once('=').unwrap();
                assert_eq!(k, name);
                hex::decode(v).unwrap()
            };
            let (pk, msg, ctx, sig) = (field("pk"), field("msg"), field("ctx"), field("sig"));
            let mut parts = head.split(' ');
            let tc = parts.next().unwrap();
            let set: u8 = parts.next().unwrap()[4..].parse().unwrap();
            let expect_pass = parts.next().unwrap() == "pass=1";
            let parameter_set = MlDsaParameterSet::from_u8(set).unwrap();

            let ix =
                new_mldsa_instruction_with_signature(parameter_set, &msg, &sig, &pk, &ctx).unwrap();
            let result = run(&ix.data, &[&ix.data]);
            if expect_pass {
                assert_eq!(result, Ok(()), "{tc}");
                passed += 1;
            } else {
                assert_eq!(result, Err(PrecompileError::InvalidSignature), "{tc}");
            }
            count += 1;
        }
        assert_eq!(count, 14);
        assert_eq!(passed, 4);
    }

    #[test]
    fn test_valid_all_parameter_sets() {
        for parameter_set in MlDsaParameterSet::ALL {
            for context in [&b""[..], b"x1-vault", &[0xa5; 255]] {
                let (data, _, _) = single(parameter_set, b"hello, post-quantum world", context);
                assert_eq!(run(&data, &[&data]), Ok(()), "{parameter_set:?}");
            }
            // empty message
            let (data, _, _) = single(parameter_set, b"", b"");
            assert_eq!(run(&data, &[&data]), Ok(()));
        }
    }

    #[test]
    fn test_wrong_message_pubkey_context_signature() {
        let p = MlDsaParameterSet::MlDsa44;
        let msg = b"transfer 1 XNT to vault";
        let (data, _, _) = single(p, msg, b"ctx");
        let offsets = header_offsets(&data);

        // wrong message
        let mut bad = data.clone();
        bad[usize::from(offsets.message_data_offset)] ^= 1;
        assert_eq!(run(&bad, &[&bad]), Err(PrecompileError::InvalidSignature));

        // wrong public key (another valid key)
        let (other_pk, _) = sign::<MlDsa44>(&[9u8; 32], msg, b"ctx");
        let mut bad = data.clone();
        let pk_start = usize::from(offsets.public_key_offset);
        bad[pk_start..pk_start + other_pk.len()].copy_from_slice(&other_pk);
        assert_eq!(run(&bad, &[&bad]), Err(PrecompileError::InvalidSignature));

        // wrong context
        let mut bad = data.clone();
        bad[usize::from(offsets.context_offset)] ^= 1;
        assert_eq!(run(&bad, &[&bad]), Err(PrecompileError::InvalidSignature));

        // signature made with a context, verified without it
        let mut no_ctx = offsets;
        no_ctx.context_size = 0;
        let bad = with_offsets(&data, &no_ctx);
        assert_eq!(run(&bad, &[&bad]), Err(PrecompileError::InvalidSignature));

        // tampered signature: flip a bit in c_tilde, in z, and in the hint area
        let sig_start = usize::from(offsets.signature_offset);
        for pos in [0, 100, 1000, p.signature_size() - 1] {
            let mut bad = data.clone();
            bad[sig_start + pos] ^= 0x01;
            assert_eq!(
                run(&bad, &[&bad]),
                Err(PrecompileError::InvalidSignature),
                "pos {pos}"
            );
        }
        // all-zero / all-0xff signatures
        for byte in [0x00, 0xff] {
            let mut bad = data.clone();
            bad[sig_start..sig_start + p.signature_size()].fill(byte);
            assert_eq!(run(&bad, &[&bad]), Err(PrecompileError::InvalidSignature));
        }
    }

    #[test]
    fn test_signature_from_other_parameter_set_rejected() {
        // A valid ML-DSA-44 signature/key reinterpreted as ML-DSA-65 is
        // either out of bounds or invalid.
        let (data, _, _) = single(MlDsaParameterSet::MlDsa44, b"m", b"");
        let mut offsets = header_offsets(&data);
        offsets.parameter_set = 65;
        let bad = with_offsets(&data, &offsets);
        assert_eq!(run(&bad, &[&bad]), Err(PrecompileError::InvalidDataOffsets));
    }

    #[test]
    fn test_instruction_header_errors() {
        assert_eq!(
            run(&[], &[]),
            Err(PrecompileError::InvalidInstructionDataSize)
        );
        assert_eq!(
            run(&[1], &[]),
            Err(PrecompileError::InvalidInstructionDataSize)
        );
        // zero signatures
        assert_eq!(
            run(&[0, 0], &[]),
            Err(PrecompileError::InvalidInstructionDataSize)
        );
        // too many signatures
        let mut data = vec![9u8, 0];
        data.extend(std::iter::repeat_n(
            0,
            9 * SIGNATURE_OFFSETS_SERIALIZED_SIZE,
        ));
        assert_eq!(
            run(&data, &[]),
            Err(PrecompileError::InvalidInstructionDataSize)
        );
        // offsets truncated
        let (data, _, _) = single(MlDsaParameterSet::MlDsa44, b"m", b"");
        assert_eq!(
            run(&data[..DATA_START - 1], &[]),
            Err(PrecompileError::InvalidInstructionDataSize)
        );
        let mut two = data.clone();
        two[0] = 2;
        two.truncate(DATA_START + SIGNATURE_OFFSETS_SERIALIZED_SIZE - 1);
        assert_eq!(
            run(&two, &[]),
            Err(PrecompileError::InvalidInstructionDataSize)
        );
        // non-zero padding
        let mut bad = data.clone();
        bad[1] = 1;
        assert_eq!(
            run(&bad, &[&bad]),
            Err(PrecompileError::InvalidInstructionDataSize)
        );
    }

    #[test]
    fn test_offsets_errors() {
        let (data, _, _) = single(MlDsaParameterSet::MlDsa44, b"message", b"ctx");
        let offsets = header_offsets(&data);
        let len = u16::try_from(data.len()).unwrap();
        let check = |o: MlDsaSignatureOffsets, expected| {
            let bad = with_offsets(&data, &o);
            assert_eq!(run(&bad, &[&bad]), expected, "{o:?}");
        };

        // unknown parameter sets
        for set in [0u8, 1, 43, 45, 64, 66, 86, 88, 255] {
            check(
                MlDsaSignatureOffsets {
                    parameter_set: set,
                    ..offsets
                },
                Err(PrecompileError::InvalidDataOffsets),
            );
        }
        // reserved byte
        check(
            MlDsaSignatureOffsets {
                reserved: 1,
                ..offsets
            },
            Err(PrecompileError::InvalidDataOffsets),
        );
        // context longer than 255
        check(
            MlDsaSignatureOffsets {
                context_size: 256,
                ..offsets
            },
            Err(PrecompileError::InvalidDataOffsets),
        );
        // out of bounds offsets, one field at a time
        check(
            MlDsaSignatureOffsets {
                signature_offset: offsets.signature_offset + 1 + 1312 + 3 + 7,
                ..offsets
            },
            Err(PrecompileError::InvalidDataOffsets),
        );
        check(
            MlDsaSignatureOffsets {
                public_key_offset: len - 1311,
                ..offsets
            },
            Err(PrecompileError::InvalidDataOffsets),
        );
        check(
            MlDsaSignatureOffsets {
                message_data_size: 8,
                ..offsets
            },
            Err(PrecompileError::InvalidDataOffsets),
        );
        check(
            MlDsaSignatureOffsets {
                message_data_offset: u16::MAX,
                ..offsets
            },
            Err(PrecompileError::InvalidDataOffsets),
        );
        check(
            MlDsaSignatureOffsets {
                context_offset: len,
                ..offsets
            },
            Err(PrecompileError::InvalidDataOffsets),
        );
        // out of range instruction indexes (only one instruction in the tx)
        for index in [1u16, 2, 100, u16::MAX - 1] {
            check(
                MlDsaSignatureOffsets {
                    signature_instruction_index: index,
                    ..offsets
                },
                Err(PrecompileError::InvalidDataOffsets),
            );
            check(
                MlDsaSignatureOffsets {
                    public_key_instruction_index: index,
                    ..offsets
                },
                Err(PrecompileError::InvalidDataOffsets),
            );
            check(
                MlDsaSignatureOffsets {
                    message_instruction_index: index,
                    ..offsets
                },
                Err(PrecompileError::InvalidDataOffsets),
            );
            check(
                MlDsaSignatureOffsets {
                    context_instruction_index: index,
                    ..offsets
                },
                Err(PrecompileError::InvalidDataOffsets),
            );
        }
        // explicit index 0 == the precompile instruction itself here
        check(
            MlDsaSignatureOffsets {
                signature_instruction_index: 0,
                public_key_instruction_index: 0,
                message_instruction_index: 0,
                context_instruction_index: 0,
                ..offsets
            },
            Ok(()),
        );
    }

    #[test]
    fn test_offsets_checked_before_verification() {
        // First record has a bad signature, second has bad offsets: the
        // offsets error wins because all records are resolved first.
        let (data, _, _) = single(MlDsaParameterSet::MlDsa44, b"m", b"");
        let good = header_offsets(&data);
        let bad_offsets = MlDsaSignatureOffsets {
            message_data_size: u16::MAX,
            ..good
        };
        let payload = &data[DATA_START..];
        let shift = SIGNATURE_OFFSETS_SERIALIZED_SIZE as u16;
        let shift_offsets = |o: MlDsaSignatureOffsets| MlDsaSignatureOffsets {
            signature_offset: o.signature_offset + shift,
            public_key_offset: o.public_key_offset + shift,
            message_data_offset: o.message_data_offset + shift,
            context_offset: o.context_offset + shift,
            ..o
        };
        let mut ix_data = vec![2u8, 0];
        ix_data.extend_from_slice(&shift_offsets(good).to_bytes());
        ix_data.extend_from_slice(&shift_offsets(bad_offsets).to_bytes());
        ix_data.extend_from_slice(payload);
        // corrupt the signature of record 1
        let sig_at = usize::from(shift_offsets(good).signature_offset);
        ix_data[sig_at] ^= 1;
        assert_eq!(
            run(&ix_data, &[&ix_data]),
            Err(PrecompileError::InvalidDataOffsets)
        );
    }

    #[test]
    fn test_multiple_signatures_cross_instruction() {
        // Instruction 0: ML-DSA-44 public key + signature for message A
        // Instruction 1: the messages (as if carried by the consuming program)
        // Instruction 2: ML-DSA-65 public key + signature for message B (with ctx)
        // Instruction 3: the precompile instruction with offsets only.
        let msg_a = b"message A".to_vec();
        let msg_b = b"message B".to_vec();
        let ctx_b = b"vault-v1".to_vec();
        let (pk_a, sig_a) = sign_set(MlDsaParameterSet::MlDsa44, &msg_a, b"");
        let (pk_b, sig_b) = sign_set(MlDsaParameterSet::MlDsa65, &msg_b, &ctx_b);

        let ix0 = [pk_a.clone(), sig_a.clone()].concat();
        let ix1 = [msg_a.clone(), msg_b.clone(), ctx_b.clone()].concat();
        let ix2 = [sig_b.clone(), pk_b.clone()].concat();
        let u = |v: usize| u16::try_from(v).unwrap();

        let offsets_a = MlDsaSignatureOffsets {
            parameter_set: 44,
            reserved: 0,
            public_key_offset: 0,
            public_key_instruction_index: 0,
            signature_offset: u(pk_a.len()),
            signature_instruction_index: 0,
            message_data_offset: 0,
            message_data_size: u(msg_a.len()),
            message_instruction_index: 1,
            context_offset: 0,
            context_size: 0,
            context_instruction_index: 1,
        };
        let offsets_b = MlDsaSignatureOffsets {
            parameter_set: 65,
            reserved: 0,
            signature_offset: 0,
            signature_instruction_index: 2,
            public_key_offset: u(sig_b.len()),
            public_key_instruction_index: 2,
            message_data_offset: u(msg_a.len()),
            message_data_size: u(msg_b.len()),
            message_instruction_index: 1,
            context_offset: u(msg_a.len() + msg_b.len()),
            context_size: u(ctx_b.len()),
            context_instruction_index: 1,
        };
        let ix3 = offsets_to_mldsa_instruction(&[offsets_a, offsets_b, offsets_a])
            .unwrap()
            .data;
        assert_eq!(ix3[0], 3);
        let datas: [&[u8]; 4] = [&ix0, &ix1, &ix2, &ix3];
        assert_eq!(run(&ix3, &datas), Ok(()));

        // Swapping the two messages breaks both signatures.
        let ix1_swapped = [msg_b.clone(), msg_a.clone(), ctx_b.clone()].concat();
        let datas: [&[u8]; 4] = [&ix0, &ix1_swapped, &ix2, &ix3];
        assert_eq!(run(&ix3, &datas), Err(PrecompileError::InvalidSignature));

        // One bad signature among several fails the whole instruction.
        let mut ix2_bad = ix2.clone();
        ix2_bad[5] ^= 1;
        let datas: [&[u8]; 4] = [&ix0, &ix1, &ix2_bad, &ix3];
        assert_eq!(run(&ix3, &datas), Err(PrecompileError::InvalidSignature));

        // Missing referenced instruction.
        let datas: [&[u8]; 2] = [&ix0, &ix1];
        assert_eq!(run(&ix3, &datas), Err(PrecompileError::InvalidDataOffsets));
    }

    #[test]
    fn test_hybrid_ed25519_and_mldsa_same_message() {
        // A hybrid scheme: the same message is covered by an ed25519
        // precompile instruction and by an ML-DSA precompile instruction that
        // references the message bytes inside the ed25519 instruction.
        use ed25519_dalek::Signer as _;
        let message = b"hybrid: withdraw 5 XNT";
        let secret = ed25519_dalek::SecretKey::from_bytes(&[3u8; 32]).unwrap();
        let public = ed25519_dalek::PublicKey::from(&secret);
        let ed_keypair = ed25519_dalek::Keypair { secret, public };
        let ed_sig = ed_keypair.sign(message).to_bytes();
        let ed_ix = solana_ed25519_program::new_ed25519_instruction_with_signature(
            message,
            &ed_sig,
            &ed_keypair.public.to_bytes(),
        );
        let ed_msg_offset = ed_ix.data.len() - message.len();
        assert_eq!(&ed_ix.data[ed_msg_offset..], message);

        let (pk, sig) = sign_set(MlDsaParameterSet::MlDsa44, message, b"");
        let mut ml_ix =
            new_mldsa_instruction_with_signature(MlDsaParameterSet::MlDsa44, b"", &sig, &pk, b"")
                .unwrap()
                .data;
        let mut offsets = header_offsets(&ml_ix);
        offsets.message_instruction_index = 0;
        offsets.message_data_offset = u16::try_from(ed_msg_offset).unwrap();
        offsets.message_data_size = u16::try_from(message.len()).unwrap();
        ml_ix = with_offsets(&ml_ix, &offsets);

        let datas: [&[u8]; 2] = [&ed_ix.data, &ml_ix];
        assert_eq!(
            crate::ed25519::verify(&ed_ix.data, &datas, &FeatureSet::all_enabled()),
            Ok(())
        );
        assert_eq!(run(&ml_ix, &datas), Ok(()));
    }

    #[test]
    fn test_signer_trait_signature_verifies() {
        // Randomized/hedged signatures from the `Signer` trait also verify
        // (verification is independent of the signing randomness).
        let signing_key = SigningKey::<MlDsa44>::from_seed(&SEED.into());
        let message = b"hedged";
        let sig = signing_key.sign(message).encode().to_vec();
        let pk = signing_key.as_ref().to_bytes().to_vec();
        let ix = new_mldsa_instruction_with_signature(
            MlDsaParameterSet::MlDsa44,
            message,
            &sig,
            &pk,
            b"",
        )
        .unwrap();
        assert_eq!(run(&ix.data, &[&ix.data]), Ok(()));
        assert_eq!(ix.program_id, id());
    }

    #[test]
    fn test_precompile_registered_behind_feature() {
        use agave_feature_set::enable_mldsa_precompile;
        let (data, _, _) = single(MlDsaParameterSet::MlDsa44, b"m", b"");
        let mut bad = data.clone();
        bad[DATA_START + 1312] ^= 1;

        // Feature inactive: not a precompile, nothing is verified.
        assert!(!crate::is_precompile(&id(), |_| false));
        assert!(crate::get_precompile(&id(), |_| false).is_none());
        assert!(!crate::is_precompile(&id(), |f| f != &enable_mldsa_precompile::id()));
        let compiled = |data: &[u8]| solana_message::compiled_instruction::CompiledInstruction {
            program_id_index: 0,
            accounts: vec![],
            data: data.to_vec(),
        };
        let inactive = FeatureSet::default();
        assert!(!inactive.is_active(&enable_mldsa_precompile::id()));
        assert_eq!(
            crate::verify_if_precompile(&id(), &compiled(&bad), &[compiled(&bad)], &inactive),
            Ok(())
        );

        // Feature active: registered and verifies.
        let mut active = FeatureSet::default();
        active.activate(&enable_mldsa_precompile::id(), 0);
        assert!(crate::is_precompile(&id(), |f| active.is_active(f)));
        let program_id = id();
        let precompile = crate::get_precompile(&program_id, |f| active.is_active(f)).unwrap();
        assert_eq!(precompile.feature, Some(enable_mldsa_precompile::id()));
        assert_eq!(
            crate::verify_if_precompile(&id(), &compiled(&data), &[compiled(&data)], &active),
            Ok(())
        );
        assert_eq!(
            crate::verify_if_precompile(&id(), &compiled(&bad), &[compiled(&bad)], &active),
            Err(PrecompileError::InvalidSignature)
        );
    }
}

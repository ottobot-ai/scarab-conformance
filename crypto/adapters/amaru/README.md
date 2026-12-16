<!-- SPDX-License-Identifier: Apache-2.0 -->
# Amaru adapter

Answers the dataset with [Amaru](https://github.com/pragma-org/amaru)'s own crates, at the commit pinned in
[`Cargo.toml`](Cargo.toml) (`bfefd548`). It follows [ADDING-A-NODE.md](../../ADDING-A-NODE.md).

## Run it

Amaru's workspace needs the nightly toolchain its own `rust-toolchain.toml` names, which
[`rust-toolchain.toml`](rust-toolchain.toml) repeats; `rustup` installs it on the first build.

```sh
cd crypto/adapters/amaru
cargo build --release
target/release/crypto-conformance-amaru ../../dataset amaru.jsonl
python3 -I ../../scripts/verify.py ../../dataset --release 11.1.3 --include-inferred \
  --actual amaru=amaru.jsonl --implementation amaru --implementation-commit bfefd548217fd2402220f3c109f48dde8fa881c1
```

## What answers each operation

| Operation | Amaru function | Notes |
|---|---|---|
| `ed25519.verify`, `shelley-strict` | `amaru_kernel::verify_ed25519_signature` (the transaction-witness check) | `VerificationKey` and `Ed25519Signature` take the lengths |
| `ed25519.verify`, `byron-donna` | none | `unsupported`: Amaru validates no Byron data |
| `vrf.draft03.verify` | `vrf::Proof::try_from`, `vrf::Proof::verify` for a 32-byte alpha (the header's); `vrf_dalek::vrf03::VrfProof03` for other lengths | `vrf::Input` holds 32 bytes; `vrf_dalek` is the crate behind it, vendored in Amaru |
| `vrf.draft03.proof_to_output` | `vrf::Proof::try_from`, then `Hash::from(&Proof)` | |
| `vrf.draft03.prove` | `vrf::SecretKey::prove` for a 32-byte alpha; `vrf_dalek` for other lengths | as for verify |
| `praos.vrf_input` | `vrf::Input::new` | `unsupported` for the neutral nonce: Amaru's `Nonce` is 32 bytes |
| `praos.vrf_certificate.verify` | `praos::header::AssertVrfProofError::new` (one of `assert_all`'s checks) | On success the function has checked the computed output against the claimed one, which the adapter reports |
| `praos.vrf_derived_values` | `vrf::Derivation::{Leader, Nonce}::derive_tagged_vrf_output`, and the second hash `praos::nonce` applies | |
| `praos.check_leader_value` | `praos::header::AssertLeaderStakeError::new`, with `ConsensusParameters::create_from_active_slot_coeff` for ln(1 − f) | Relative stake as `FixedDecimal` numerator over denominator, as `assert_all` divides. `unsupported` for TPraos: Amaru validates Praos headers only |
| `opcert.verify_signature` | `praos::header::AssertOperationalCertificateError::new` | The last counter passed is the certificate's own, so only the signature is tested. On accept the adapter reports the bytes that function builds |
| `kes.sum6.verify` | `kes::Signature::verify` | `unsupported` above 2^32 − 1: `KesEvolution` is a `u32` |
| `kes.sum5.verification_key_from_seed` | `kes_summed_ed25519::kes::Sum5Kes::keygen` | |
| `kes.sum.root_from_children` | `amaru_kernel::Hasher::<256>` over the two keys | The KES crate's pair hash (`PublicKey::hash_pair`) is crate-private; it is Blake2b-256 of the two keys, which the node's public hasher computes. Composed from a public primitive, as [ADDING-A-NODE.md](../../ADDING-A-NODE.md#composing-public-primitives) allows |

A panic in a call is answered `error`.

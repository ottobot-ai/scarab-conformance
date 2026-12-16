// SPDX-License-Identifier: Apache-2.0
//! Answers the crypto conformance dataset with Amaru's own code.
//!
//! `crypto-conformance-amaru <dataset-dir> <answers.jsonl>`
//!
//! Each operation calls the narrowest public function on Amaru's validation path that takes the operation's
//! inputs; README.md names them. An input Amaru's types cannot express is `unsupported`, with the reason.

use std::{
    fs,
    io::{BufWriter, Write},
    panic,
    path::Path,
};

use amaru_kernel::{
    Ed25519Signature, Hash, Hasher, KesPeriod, OperationalCert, Slot, VerificationKey, VrfCert, ed25519,
    maths::FixedDecimal,
    vrf,
};
use amaru_ouroboros::{
    kes,
    praos::header::{AssertLeaderStakeError, AssertOperationalCertificateError, AssertVrfProofError},
};
use amaru_kernel::{ConsensusParameters, EraHistory, KesEvolution};
use dashu_int::UBig;
use kes_summed_ed25519::{kes::Sum5Kes, traits::KesSk};
use vrf_dalek::vrf03::{PublicKey03, SecretKey03, VrfProof03};
use serde_json::{Map, Value};

type Answer = Map<String, Value>;

fn outcome(name: &str) -> Answer {
    let mut m = Map::new();
    m.insert("outcome".into(), Value::from(name));
    m
}

fn accept(fields: &[(&str, Value)]) -> Answer {
    let mut m = outcome("accept");
    for (k, v) in fields {
        m.insert((*k).into(), v.clone());
    }
    m
}

fn because(name: &str, reason: &str) -> Answer {
    let mut m = outcome(name);
    m.insert("reason".into(), Value::from(reason));
    m
}

/// A missing field or invalid hex is a fault of the dataset or the adapter, never an input to the node: it panics,
/// and the case is answered `error`.
fn bytes(input: &Value, key: &str) -> Vec<u8> {
    let text = input[key].as_str().unwrap_or_else(|| panic!("input field {key} is not a string"));
    hex::decode(text).unwrap_or_else(|_| panic!("input field {key} is not hex"))
}

fn decimal(input: &Value, key: &str) -> Option<UBig> {
    input[key].as_str().and_then(|s| s.parse().ok())
}

fn word64(input: &Value, key: &str) -> Option<u64> {
    input[key].as_str().and_then(|s| s.parse().ok())
}

fn ratio(value: &Value) -> Option<FixedDecimal> {
    let n: UBig = value["numerator"].as_str()?.parse().ok()?;
    let d: UBig = value["denominator"].as_str()?.parse().ok()?;
    Some(&FixedDecimal::from(n) / &FixedDecimal::from(d))
}

fn nonce(input: &Value) -> Option<Hash<32>> {
    input["epoch_nonce"].as_str().and_then(|s| hex::decode(s).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()).map(Hash::from)
}

fn answer(case: &Value) -> Answer {
    let input = &case["input"];
    let context = &case["context"];
    match case["operation"].as_str().unwrap_or_default() {
        "ed25519.verify" => {
            if context["profile"] != "shelley-strict" {
                return because("unsupported", "Amaru validates no Byron data");
            }
            let (Ok(key), Ok(signature)) = (
                VerificationKey::try_from(bytes(input, "public_key").as_slice()),
                Ed25519Signature::try_from(bytes(input, "signature").as_slice()),
            ) else {
                return because("malformed", "VerificationKey or Ed25519Signature refused the length");
            };
            match amaru_kernel::verify_ed25519_signature(&key, &signature, &bytes(input, "message")) {
                Ok(()) => accept(&[]),
                Err(_) => outcome("reject"),
            }
        }
        "vrf.draft03.verify" => {
            let (Ok(key), Ok(proof)) = (
                <[u8; 32]>::try_from(bytes(input, "public_key")),
                <[u8; 80]>::try_from(bytes(input, "proof")),
            ) else {
                return because("malformed", "vrf::PublicKey or vrf::Proof refused the length");
            };
            let alpha = bytes(input, "alpha");
            match vrf::Input::try_from(alpha.as_slice()) {
                // A 32-byte alpha, the only length the chain carries: Amaru's own vrf::Proof::verify.
                Ok(input_32) => {
                    let Ok(proof) = vrf::Proof::try_from(&proof) else {
                        return because("reject", "proof-decode");
                    };
                    match proof.verify(&vrf::PublicKey::from(&key), &input_32) {
                        Ok(output) => accept(&[("output", Value::from(hex::encode(output.as_ref())))]),
                        Err(_) => outcome("reject"),
                    }
                }
                // Any other length: vrf_dalek, the crate behind vrf::Proof::verify, which takes any alpha.
                Err(_) => {
                    let Ok(proof) = VrfProof03::from_bytes(&proof) else {
                        return because("reject", "proof-decode (vrf_dalek)");
                    };
                    match proof.verify(&PublicKey03::from_bytes(&key), &alpha) {
                        Ok(output) => accept(&[
                            ("output", Value::from(hex::encode(output))),
                            ("reason", Value::from("vrf_dalek: the alpha is not 32 bytes")),
                        ]),
                        Err(_) => because("reject", "vrf_dalek: the alpha is not 32 bytes"),
                    }
                }
            }
        }
        "vrf.draft03.proof_to_output" => {
            let Ok(proof) = <[u8; 80]>::try_from(bytes(input, "proof")) else {
                return because("malformed", "vrf::Proof refused the length");
            };
            match vrf::Proof::try_from(&proof) {
                Ok(proof) => {
                    let output: Hash<64> = Hash::from(&proof);
                    accept(&[("output", Value::from(hex::encode(output.as_ref())))])
                }
                Err(_) => because("reject", "proof-decode"),
            }
        }
        "vrf.draft03.prove" => {
            let Ok(seed) = <[u8; 32]>::try_from(bytes(input, "seed")) else {
                return because("malformed", "vrf::SecretKey refused the length");
            };
            let alpha = bytes(input, "alpha");
            let secret = vrf::SecretKey::from(&seed);
            let public = vrf::PublicKey::from(&secret);
            let (proof_bytes, output): ([u8; 80], [u8; 64]) = match vrf::Input::try_from(alpha.as_slice()) {
                // Amaru's own vrf::SecretKey::prove, for the 32-byte alpha the chain carries.
                Ok(input_32) => {
                    let proof = secret.prove(&input_32);
                    let output: Hash<64> = Hash::from(&proof);
                    ((&proof).into(), <[u8; 64]>::try_from(output.as_ref()).unwrap_or([0; 64]))
                }
                // Any other length: vrf_dalek, the crate behind it.
                Err(_) => {
                    let sk = SecretKey03::from_bytes(&seed);
                    let pk = PublicKey03::from(&sk);
                    let proof = VrfProof03::generate(&pk, &sk, &alpha);
                    (proof.to_bytes(), proof.proof_to_hash())
                }
            };
            accept(&[
                ("public_key", Value::from(hex::encode(public.as_slice()))),
                ("proof", Value::from(hex::encode(proof_bytes))),
                ("output", Value::from(hex::encode(output))),
            ])
        }
        "praos.vrf_input" => {
            let (Some(slot), Some(nonce)) = (word64(input, "slot"), nonce(input)) else {
                return because("unsupported", "Amaru's Nonce has no neutral value");
            };
            let alpha = vrf::Input::new(Slot::from(slot), &nonce);
            accept(&[("alpha", Value::from(hex::encode(alpha.as_ref())))])
        }
        "praos.vrf_certificate.verify" => {
            let (Some(slot), Some(nonce)) = (word64(input, "slot"), nonce(input)) else {
                return because("unsupported", "Amaru's Nonce has no neutral value");
            };
            let (Ok(key), Ok(proof)) = (
                vrf::PublicKey::try_from(bytes(input, "vrf_public_key").as_slice()),
                <[u8; 80]>::try_from(bytes(input, "proof")),
            ) else {
                return because("malformed", "a length was refused");
            };
            let claimed = bytes(input, "claimed_output");
            let cert = VrfCert { output: claimed.clone().into(), proof: proof.into() };
            match AssertVrfProofError::new(Slot::from(slot), &nonce, &key, &cert) {
                // On success the function has checked that the computed output equals the claimed one.
                Ok(()) => accept(&[("output", Value::from(hex::encode(&claimed)))]),
                Err(e) => because("reject", &e.to_string()),
            }
        }
        "praos.vrf_derived_values" => {
            let output = bytes(input, "vrf_output");
            let leader = vrf::Derivation::Leader.derive_tagged_vrf_output(&output);
            let nonce = Hasher::<256>::hash(&vrf::Derivation::Nonce.derive_tagged_vrf_output(&output));
            accept(&[
                ("leader_value", Value::from(UBig::from_be_bytes(&leader).to_string())),
                ("leader_value_bytes", Value::from(hex::encode(&leader))),
                ("nonce_value", Value::from(hex::encode(nonce.as_ref()))),
            ])
        }
        "praos.check_leader_value" => {
            if context["protocol"] != "praos" {
                return because("unsupported", "Amaru validates Praos headers only");
            }
            let (Some(value), Some(stake), Some(f)) = (
                decimal(input, "leader_value"),
                ratio(&input["stake"]),
                ratio(&input["active_slot_coefficient"]),
            ) else {
                return because("error", "unreadable input");
            };
            let params = ConsensusParameters::create_from_active_slot_coeff(0, 1, 1, f, &EraHistory::default());
            let certified = FixedDecimal::from(value);
            let leader = AssertLeaderStakeError::new(params.active_slot_coeff_ln_complement(), &stake, &certified).is_ok();
            accept(&[("leader", Value::from(leader))])
        }
        "opcert.verify_signature" => {
            let (Some(counter), Some(period)) = (word64(input, "counter"), word64(input, "kes_period")) else {
                return because("unsupported", "a counter or period beyond Word64");
            };
            let hot = bytes(input, "hot_kes_verification_key");
            let (Ok(hot_key), Ok(sigma)) = (
                <[u8; 32]>::try_from(hot.clone()),
                Ed25519Signature::try_from(bytes(input, "signature").as_slice()),
            ) else {
                return because("malformed", "a length was refused");
            };
            let Ok(issuer) = ed25519::VerifyingKey::try_from(bytes(input, "cold_verification_key").as_slice()) else {
                return because("reject", "InvalidEd25519PublicKey");
            };
            let cert = OperationalCert {
                operational_cert_kes_verification_key: hot_key.into(),
                operational_cert_sequence_number: counter,
                operational_cert_kes_period: KesPeriod::from(period),
                operational_cert_sigma: sigma,
            };
            // The counter's own rule is not part of this operation: the last counter is the certificate's.
            match AssertOperationalCertificateError::new(&cert, &issuer, Some(counter)) {
                Ok(()) => {
                    // The bytes AssertOperationalCertificateError::new builds and verifies.
                    let mut signable = hot;
                    signable.extend_from_slice(&counter.to_be_bytes());
                    signable.extend_from_slice(&period.to_be_bytes());
                    accept(&[("signable", Value::from(hex::encode(signable)))])
                }
                Err(e) => because("reject", &e.to_string()),
            }
        }
        "kes.sum6.verify" => {
            let Some(period) = word64(input, "period") else {
                return because("unsupported", "a period beyond Word64");
            };
            let Ok(evolution) = u32::try_from(period) else {
                return because("unsupported", "KesEvolution is a u32");
            };
            let (Ok(key), Ok(signature)) = (
                kes::PublicKey::try_from(bytes(input, "verification_key").as_slice()),
                kes::Signature::try_from(bytes(input, "signature").as_slice()),
            ) else {
                return because("malformed", "a length was refused");
            };
            match signature.verify(KesEvolution::from(evolution), &key, &bytes(input, "message")) {
                Ok(()) => accept(&[]),
                Err(e) => because("reject", &e.to_string()),
            }
        }
        "kes.sum5.verification_key_from_seed" => {
            let mut seed = bytes(input, "seed");
            if seed.len() != 32 {
                return because("malformed", "the seed is 32 bytes");
            }
            let mut buffer = vec![0u8; Sum5Kes::SIZE + 4];
            let (_secret, public) = Sum5Kes::keygen(&mut buffer, &mut seed);
            accept(&[("verification_key", Value::from(hex::encode(public.as_bytes())))])
        }
        "kes.sum.root_from_children" => {
            // The KES crate's own pair hash (`PublicKey::hash_pair`, common.rs:66) is crate-private; it is
            // Blake2b-256 over the two keys, which the node's public `Hasher<256>` computes.
            let (left, right) = (bytes(input, "left"), bytes(input, "right"));
            if left.len() != 32 || right.len() != 32 {
                return because("malformed", "each child key is 32 bytes");
            }
            let root = Hasher::<256>::hash(&[left, right].concat());
            accept(&[("verification_key", Value::from(hex::encode(root.as_ref())))])
        }
        other => because("unsupported", &format!("operation {other}")),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: crypto-conformance-amaru <dataset-dir> <answers.jsonl>");
        std::process::exit(2);
    }
    panic::set_hook(Box::new(|_| {}));
    let mut families: Vec<_> = fs::read_dir(&args[1])
        .expect("dataset directory")
        .filter_map(Result::ok)
        .map(|e| e.path().join("cases.jsonl"))
        .filter(|p| p.exists())
        .collect();
    families.sort();
    let mut out = BufWriter::new(fs::File::create(Path::new(&args[2])).expect("answers file"));
    let mut count = 0usize;
    for file in families {
        for line in fs::read_to_string(&file).expect("cases").lines() {
            let case: Value = serde_json::from_str(line).expect("a case");
            let mut answer = panic::catch_unwind(|| answer(&case))
                .unwrap_or_else(|_| because("error", "the call panicked"));
            answer.insert("id".into(), case["id"].clone());
            writeln!(out, "{}", Value::Object(answer)).expect("write");
            count += 1;
        }
    }
    out.flush().expect("flush");
    eprintln!("{count} answers");
}

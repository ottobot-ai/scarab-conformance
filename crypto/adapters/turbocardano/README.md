<!-- SPDX-License-Identifier: Apache-2.0 -->
# TurboCardano adapter

Answers the dataset with [TurboCardano](https://github.com/r2rationality/turbocardano)'s own code, at the commit
pinned in the [`Dockerfile`](Dockerfile) (`dc98cdc1`). It follows [ADDING-A-NODE.md](../../ADDING-A-NODE.md).

## Run it

The [`Dockerfile`](Dockerfile) installs the system libraries TurboCardano's own `Dockerfile.test` uses (Ubuntu
26.04: libsodium, Boost, fmt, spdlog, zstd), checks out TurboCardano's `lib` and vendored `3rdparty/vrf03` at the
pinned commit, and compiles [`adapter.cpp`](adapter.cpp) with the library sources it needs ([`build.sh`](build.sh)).

```sh
docker build -t crypto-conformance-turbocardano crypto/adapters/turbocardano
docker run --rm -v "$PWD/crypto/dataset:/dataset:ro" -v "$PWD/out:/out" crypto-conformance-turbocardano \
  /dataset /out/turbocardano.jsonl
python3 -I crypto/scripts/verify.py crypto/dataset --release 11.1.3 --include-inferred \
  --actual turbocardano=out/turbocardano.jsonl --implementation turbocardano \
  --implementation-commit dc98cdc1c3763ec1428d29e3a5367584ecf08818
```

## What answers each operation

| Operation | TurboCardano function | Notes |
|---|---|---|
| `ed25519.verify`, both profiles | `crypto::ed25519::verify` | The same function verifies Byron headers (`cardano/byron/block.cpp`) and the Shelley-era signatures; it calls the system libsodium |
| `vrf.draft03.verify` | `crypto_vrf_ietfdraft03_verify` of the vendored `3rdparty/vrf03` | The function `cardano::vrf03_verify` wraps; the wrapper takes the expected output and returns a boolean, and this operation needs the output |
| `vrf.draft03.proof_to_output` | `crypto_vrf_ietfdraft03_proof_to_hash` of `3rdparty/vrf03` | |
| `vrf.draft03.prove` | `cardano::vrf03_create_from_seed`, `cardano::vrf03_prove` | |
| `praos.vrf_input` | `cardano::vrf_make_input` | `unsupported` for the neutral nonce: it takes a 32-byte nonce |
| `praos.vrf_certificate.verify` | `cardano::vrf_make_input`, then `cardano::vrf03_verify`, as `validator.cpp` calls them | On accept, the output it checked the proof against |
| `praos.vrf_derived_values` | `cardano::vrf_leader_value`, `cardano::vrf_nonce_value` | |
| `praos.check_leader_value` | `cardano::vrf_leader_is_eligible` | The leader value as 32 bytes for Praos (range 2^256) and 64 for TPraos (2^512), as `validator.cpp` passes them. `unsupported` for a stake or coefficient beyond 64-bit parts: `rational_u64` |
| `opcert.verify_signature` | `crypto::ed25519::verify` over the bytes `block_kes_signature::verify` (`cardano/common/common.cpp`) builds | The adapter builds the same 48 bytes and reports them on accept |
| `kes.sum6.verify` | `cardano::kes_signature<6>::verify` | |
| `kes.sum5.verification_key_from_seed` | `cardano::kes::secret<5>` | |
| `kes.sum.root_from_children` | `crypto::blake2b::digest` over the two keys, as `kes_signature::verify` computes it | |

Lengths are checked before each call, as TurboCardano's callers check them, and a wrong one is `malformed`. An
exception a call throws on an input of the right shape is answered `reject`, with its message as the reason:
TurboCardano refuses that input.

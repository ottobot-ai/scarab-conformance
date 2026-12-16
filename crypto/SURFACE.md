<!-- SPDX-License-Identifier: Apache-2.0 -->
# The cryptographic surface of a Cardano node

This is the inventory the crypto dataset is measured against. It lists every place where a node computes a
verdict or bytes with a cryptographic primitive *and two nodes must agree on the result*, whatever language or
library they use. It is wider than any single implementation, Scarab included. Each entry names:

- the primitive and the **profile** the reference gives it (the same primitive can have several);
- where it is evaluated, and from which input: chain data, a genesis file, an operator's file, or only an API;
- the edge cases, each with the reason it is there: a divergence seen between implementations, or a property of
  the reference that a careful implementer would not guess;
- its status in this dataset: **seeded** (cases exist, with their family), **planned** (no case yet; the order
  is in [PROPOSAL.md](PROPOSAL.md#8-roadmap)), **adjacent** (it belongs to another dataset, named), or **out**
  (not testable with input→output vectors; the method that would test it is named).

Statements marked *to pin* are understood from the reference's design but have not yet been checked at a source
pin. A case is written for one only after that check.

## 0. Cross-cutting edge dimensions

Most divergences between implementations fall into a few classes that recur across primitives. Every family below
says which of them apply.

| Class | What varies | Why implementations diverge |
|---|---|---|
| **Encoding canonicality** | Field elements encoded at or above p; scalars at or above L (Ed25519) or n (secp256k1); the sign bit of x = 0 | RFC 8032 lets a verifier accept or refuse non-canonical encodings, and libraries chose differently. libsodium refuses S ≥ L; ed25519-donna, on Byron's path, accepts S up to 2^253 |
| **Small and mixed order** | Points of order 1, 2, 4 or 8; a point plus a torsion component | The cofactored and cofactorless equations agree on prime-order points and differ on mixed-order ones. libsodium refuses small-order A and R but accepts mixed order (speccheck case 3) |
| **Cofactored vs cofactorless; batch vs single** | Whether [8] multiplies the verification equation; whether verification is batched | Batch verification is cofactored by construction. A node that batches Ed25519 to go faster changes verdicts on mixed-order keys unless it falls back to the single check |
| **Length and shape** | Empty, short, long or oversized keys, signatures, proofs and messages | In the reference the CBOR decoder or the Haskell deserialiser refuses most of these before the native call. What counts is *which layer* refuses, and that a library does not silently truncate or zero-pad |
| **Integer boundaries** | Word64 and Word32 limits, periods at 2^32, counters at 2^64 − 1 | Mixed machine-word and big-integer arithmetic. The reference's own boundaries (`m + 1` in Word64; KES periods past 2^32) are not intuitive |
| **Endianness and fixed width** | Big-endian 8-byte slots, counters and periods inside hashed or signed bytes | A little-endian write gives a valid-looking signature over the wrong bytes (seeded: `opcert-signature/*.little-endian`, `praos-vrf-certificate/*.little-endian-slot`) |
| **Original bytes vs re-encoding** | What is hashed or signed: bytes as received, or a re-serialisation | The reference hashes original bytes; a node that re-encodes gets different hashes on non-canonical but valid CBOR |
| **Domain separation** | Fixed prefixes and tags: `"L"` and `"N"` for VRF outputs, script language tags, Byron signing tags, BLS DSTs | A missing or wrong prefix gives plausible bytes that differ |
| **Profile by era or context** | The same primitive with different rules: Byron vs Shelley Ed25519; TPraos vs Praos VRF use | A node that keeps one profile for every era refuses valid Byron data or accepts invalid Shelley data |
| **Profile by release and build** | The same source with different packages per release, or with assertions compiled in or out | 11.1.3 and 11.2.4 link different Haskell crypto packages (below). Sum KES's leaf check of the period is a Haskell `assert`, absent from optimised builds |
| **Error vs false** | Whether a malformed input fails evaluation or returns a negative verdict | Only meaningful for Plutus builtins, where the two give different script outcomes and costs |
| **Reference-specific algorithms** | Constructions that are not in any RFC: draft-03 VRF, Sum KES, the E34 fixed-point leader check | A standard library does not implement them. A port of the newer RFC 9381 VRF gives different proofs and outputs |

### What the releases link

Read from the 11.1.3 and 11.2.4 release images (the binaries' embedded package ids and the images' Nix closures):

| Component | 11.1.3 | 11.2.4 | Consequence |
|---|---|---|---|
| libsodium (IntersectMBO fork) | libsodium-vrf 1.0.18, statically linked | the same compiled code (138 of 139 functions identical after masking addresses) | Ed25519 (strict) and VRF verdicts carry from one release to the other. The official 11.1.3 container image's node instead loads a separately compiled shared library of the fork, the oracle here, and verdicts on it are inferred, not observed, for the archives' static copy |
| blst | 0.3.15 | 0.3.15 | |
| secp256k1 | 0.3.2 | 0.3.2 | |
| cardano-crypto-class | 2.5.1.0 | 2.6.0.1 | The Haskell layer of KES, DSIGN and VRF changed; KES verdicts need re-observing for 11.2 |
| cardano-crypto-praos | 2.2.4.0 | 2.2.4.0 | |
| cardano-crypto-wrapper / cardano-crypto / crypton (Byron) | 1.7.0.0 / 1.3.0 / 1.0.6 | 1.8.0.0 / 1.4.0 / 1.1.5 | Byron Ed25519 verdicts need re-observing for 11.2 |
| plutus-core | 1.70.0.0 | 1.71.0.0 | The builtins' wrappers may differ; checked per builtin |
| cardano-ledger-core | 1.21.0.0 | 1.23.0.0 | `BaseTypes.hs` (FixedPoint, activeSlotLog) differs between the 11.1.3 and 11.2.1 ledger pins |

Both binaries also link the **draft-13 batch-compatible VRF** (`crypto_vrf_ietfdraft13_*`), which no era uses for
verification today. It belongs in the dataset before anything adopts it (§ 7).

## 1. Primitive profiles

### 1.1 Ed25519, strict (Shelley and later)

- **Reference**: `crypto_sign_ed25519_verify_detached` of the IntersectMBO libsodium fork, built without
  `ED25519_COMPAT`, behind cardano-crypto-class `Ed25519DSIGN`.
- **Rules**: S must be canonical (S < L); R and A must not be of small order (a blacklist that includes
  non-canonical encodings of small-order points); A must be a canonical encoding; the equation is
  **cofactorless**, checked by re-encoding [S]B − [h]A and comparing the bytes with R. So a non-canonical R can
  never verify, and a **mixed-order A is accepted** when the cofactorless equation holds.
- **Used by**: transaction vkey witnesses, bootstrap witnesses, the operational certificate's cold signature,
  each KES leaf, and Plutus `verifyEd25519Signature` (§ 4). Witnesses by genesis delegates (genesis delegation,
  MIR) and by Conway committee and DRep keys are vkey witnesses too (*to pin*: no other verifier on those paths).
- **Edge cases**:

  | Case | Why | Status |
  |---|---|---|
  | S = S′ + L (1,024 libsodium known answers) | The classic malleability: a verifier without the S < L check accepts it, and the Byron profile does (§ 1.2) | seeded `ed25519-strict` |
  | The 12 speccheck cases (small-order A and R, mixed order, non-canonical A and R, S at or above L) | Verdicts differ between libsodium, dalek, Bouncy Castle, Go, OpenSSL and Zebra. Bouncy Castle 1.85.2 accepts cases 2, 4 and 5, which libsodium refuses | seeded |
  | Wycheproof's 151 Ed25519 cases, 12 of them of the wrong length | Broad coverage of encodings and signatures | seeded |
  | Ledger witnesses over the 32 raw bytes of the body hash | Signing the CBOR of the hash, or the body itself, is a real porting error | seeded (8 rows) |
  | Empty message; messages of 1 MiB and more | Streaming and length limits | planned (the empty message is seeded) |
  | A with x = 0 and the sign bit set (a negative-zero encoding) | Point decoders differ on whether they refuse it | planned |
  | Every small-order point under each non-canonical y encoding, as A and as R | The blacklist matches bytes, so each encoding needs its own case | planned (a subset is seeded through the speccheck and Byron sets) |
  | **Batch verification** on mixed-order inputs | The verdict differs from single verification (see § 0). A node that batches must reproduce single-verification verdicts | planned: a paired set, each passing alone, run as a batch |

### 1.2 Ed25519, Byron

- **Reference**: `verifySignatureRaw` and `verifyRedeemSigRaw` of cardano-crypto-wrapper, through
  cardano-crypto's `Wallet.verify` to crypton's **ed25519-donna** `ed25519_sign_open`.
- **Rules**: S below 2^253 and reduced mod L, so **S + L is accepted**; A is read with y mod p, of any order; R is
  compared as bytes; no cofactor.
- **Used by**: Byron block signatures (direct and delegated), delegation certificates, update proposals and votes,
  and transaction witnesses (vkey with a 64-byte extended key, and redeem). Shelley-era *bootstrap* witnesses
  use the **strict** profile, not this one.
- **Edge cases**: every strict-profile class above, verified against this profile, gives the cases where the two
  profiles part (seeded, `ed25519-byron`, 2,788 cases). Planned, because they are not Ed25519 alone:
  - the signed bytes: a **signing tag** followed by the protocol magic for most tags, followed by the CBOR of the
    data (*to pin*: cardano-crypto-wrapper `Signing/Tag.hs`). The magic makes the bytes differ between mainnet
    and testnets;
  - the extended public key: 64 bytes (the key then the chain code), of which verification reads the first 32;
  - heavyweight and lightweight delegation (proxy) signatures over their own signable bytes;
  - redeem (AVVM) keys.
- **Release note**: the Byron path's packages changed between 11.1.3 and 11.2.4. The seed applies to 11.1.3 only
  until it is re-observed.

### 1.3 VRF, ECVRF-ED25519-SHA512-Elligator2, draft-03

- **Reference**: `crypto_vrf_ietfdraft03_{verify, prove, proof_to_hash, keypair_from_seed}` of the libsodium fork,
  behind cardano-crypto-praos `PraosVRF`.
- **Rules**: the key must be canonical and not of small order; Gamma must decode; s must be canonical; c is 16
  bytes. Hash-to-curve is the fork's draft-03 Elligator2, *not* RFC 9381's. The output is SHA-512 over the
  suite byte, 0x03 and the encoding of [8]Gamma.
- **Edge cases**:

  | Case | Why | Status |
  |---|---|---|
  | The IETF draft-03 examples and cardano-base's generated vectors: keygen, prove, output, verify | Determinism: the proof bytes are fixed by the key and alpha, so prover output can be compared byte for byte | seeded `vrf-draft03-prove`, `-verify` |
  | Bit flips in every byte of Gamma, c and s; 45 non-canonical s; 36 point-boundary encodings | Decoders and scalar checks | seeded (2,018 refusals) |
  | Proof to output **without verification** on edge proofs: s + L, s = L, s = L − 1, 2^252, s with bit 255 set; Gamma at the identity, of order 2 or 8, the basepoint, non-canonical, off-curve | The output is read from the proof before or apart from verification (a prover's `evalVRF`). The fork refuses some of these and returns an output for others | seeded `vrf-draft03-proof-to-output` |
  | A key of small order, and a non-canonical key | | seeded within the point-boundary rows |
  | An empty alpha; alphas of 32 bytes (the only length the chain uses) and of 1 MiB and more | The chain passes 32 bytes; the API takes any length. An implementation may bound it (reachability `api`) | partly seeded (empty); planned |
  | The same proof under the draft-13 or RFC 9381 suite | A porter's most likely mistake | planned, as negative controls |

### 1.4 KES, Sum6 over Ed25519 and Blake2b-256

- **Reference**: `Sum6KES Ed25519DSIGN Blake2b_256` of cardano-crypto-class. A signature is 448 bytes: the leaf's
  64-byte Ed25519 signature, then a pair of 32-byte keys (vk0, vk1) for each of the six levels. The verification
  key is Blake2b-256(vk0 ‖ vk1) at every level. Verification descends left when t < half the level's periods,
  otherwise right with t reduced.
- **Edge cases**:

  | Case | Why | Status |
  |---|---|---|
  | Periods 0, 35 and 63 on their own leaves | Leaf selection | seeded `kes-sum6-verify` |
  | **Periods 64 and 2^32 + 63, and Word64 max − 1, verify with leaf 63's signature** | Above 63 the descent always goes right, and the leaf's only check of the remaining period is `assert (t == 0)` (`KES/Single.hs:104-106` at cardano-base 060819b5), which GHC drops from optimised builds. A different build of the same source would refuse. The verdict is the release build's | seeded |
  | Period 2^32 with leaf 0's signature, and period 62 with leaf 63's, are refused | Controls for the row above: the descent reaches another leaf, so a node that accepts these is not checking the path | seeded |
  | Every level boundary: t = 1, 2, 4, 8, 16, 32 and the period on either side of each | Off-by-one at each split | planned |
  | vk0 and vk1 swapped at each level; a wrong child hash at each level; the leaf signature mutated in each byte | Every check on the path | planned (a model-derived set of 17,332 exists in Scarab and needs re-observing on the reference before import) |
  | A strict-Ed25519 edge case at the leaf (S + L, small-order hot key) | The leaf is the strict profile | planned |
  | Reachability: on chain the OCERT window bounds t to MaxKESEvolutions − 1 (61 on mainnet) | Periods ≥ 64 reach the KES check only if a genesis sets `maxKESEvolutions` above 64, which a testnet can do | recorded as `api` |
- **Key generation and evolution** (block producers): the seed expansion of a Sum key (the right subtree's seed
  and keys), evolution, and signing at period t. Seeded: `kes-sum6-keygen` (3 subtree seeds from cardano-cli).
  Planned: whole-key generation and signing at chosen periods from published test seeds.

### 1.5 Hash functions

| Primitive | Where | Edge cases | Status |
|---|---|---|---|
| Blake2b-256 | Transaction ids, header and body hashes, datum hashes, script data hash, KES keys, the VRF input, the nonce, VRF key hashes, Plutus `blake2b_256` | Empty input; inputs at multiples of the 128-byte block | seeded indirectly; planned as known answers |
| Blake2b-224 | Key and script hashes, pool ids, Byron address roots, Plutus `blake2b_224` | as above | planned |
| SHA-256, SHA3-256, Keccak-256, RIPEMD-160 | Plutus builtins; SHA3-256 in Byron address roots | **Keccak-256 vs SHA3-256** padding (0x01 vs 0x06) is the classic confusion | planned (§ 4) |
| SHA-512 | Inside Ed25519 and the VRF | covered by those families | — |
| CRC32 | Byron addresses (integrity, not security) | A wrong CRC must be refused by the address decoder | adjacent (CBOR dataset) |

## 2. Consensus: header and chain evaluations

| Evaluation | Construction (reference) | Edge cases and why | Status |
|---|---|---|---|
| **Praos VRF input** (Babbage onwards) | Blake2b-256(slot as 8 big-endian bytes ‖ η₀ bytes); a neutral η₀ adds no bytes (cardano-protocol `Praos/VRF.hs` `mkInputVRF`) | The neutral nonce; slots at 0, 2^63 and 2^64 − 1; zero and high-byte nonces | seeded `praos-vrf-input` |
| **Praos VRF certificate** | Verify the header's proof against the input, then compare the output with the one the header claims | A wrong slot, a little-endian slot, a neutral or wrong nonce, a proof bit, a key bit, a claimed-output bit (seeded on Amaru's public preprod headers) | seeded `praos-vrf-certificate` |
| **Leader value and nonce contribution** (Praos) | Leader: Blake2b-256("L" ‖ output) as a big-endian natural in [0, 2^256). Nonce: Blake2b-256(Blake2b-256("N" ‖ output)) | The prefixes, the double hash, big-endian | seeded `praos-vrf-derived` |
| **TPraos VRF** (Shelley to Alonzo) | Two certificates per header, nonce and leader, over seeds `mkSeed seedEta` and `mkSeed seedL`: Blake2b-256(slot BE8 ‖ η₀) XOR a fixed seed. The leader value is the raw 64-byte output in [0, 2^512); the nonce contribution is a hash of the output (*to pin*: cardano-protocol `TPraos/BHeader.hs`) | The XOR, the two certificates, the 2^512 range | planned |
| **Leader check** | `checkLeaderNatValue`: E34 fixed point, `ln'` via `splitLn`, then `taylorExpCmp` with an iteration bound; the bound reached (`MaxReached`) means not a leader. f = 1 short-circuits before any arithmetic: **every pool leads every slot, a pool of zero stake included** | Values either side of 1 − (1 − f)^σ at relative 10^−3, 10^−12 and 10^−24 (decided at E34 resolution: **IEEE double gets these wrong**); f around 1 − 1/e, where `splitLn`'s exponent changes; f = 1; σ = 0; σ as an unreduced rational with parts beyond Word64 (a ledger `IndividualPoolStake`); f = (2^64 − 2)/(2^64 − 1); both ranges. Not yet covered: a comparison that reaches `MaxReached` | seeded `leader-threshold` (490, inferred for 11.1.3); `MaxReached` planned |
| **Operational certificate signature** | Cold Ed25519 (strict) over hot vk (32) ‖ counter (BE8) ‖ KES period (BE8): 48 bytes | Each field mutated; little-endian integers; counter 2^64 − 1 | seeded `opcert-signature` (28); the serialisation boundaries are planned |
| OCERT rule | Counter m ≤ n ≤ m + 1, with m + 1 in Word64; the KES window c₀ ≤ kp < c₀ + MaxKESEvolutions; KES verification of the header body | The order of the checks; the window boundary (61 vs 62); the counter at 2^64 − 1 | adjacent: header-validation dataset |
| VRF key binding | The header's VRF key hash must equal the pool's registered one | A wrong key hash; a pool not in the distribution | adjacent: header validation |
| Header hash, previous hash, body hash | Blake2b-256 of original bytes; the body hash combines the hashes of its segments (three before Alonzo, four after) (*to pin*) | Original bytes; empty segments; segment order | adjacent: header validation (the bytes), with known answers here |
| **Nonce evolution** | η_v′ = η_v ⭒ nonce value; ⭒ = Blake2b-256(a ‖ b), with the neutral nonce as identity; the candidate nonce frozen at the stability window; the epoch nonce from η_c and the previous epoch's last header hash, plus extra entropy before Babbage (*to pin*: ledger `BaseTypes.hs` `⭒`, the Praos and TPraos tick rules, and the window per era) | The identity cases (neutral ⭒ x = x); the window boundary slot; extra entropy | the combinator is planned here; the windows belong to the epoch-boundary dataset |
| Byron block signatures | Direct, heavyweight-delegated or lightweight-delegated; signed with tag and protocol magic | Each signature type; the protocol magic | planned (§ 1.2) |

## 3. Ledger: transaction evaluations

The primitives here are § 1's. What two nodes can disagree on is **which bytes** go in, which is mostly a
question for the ledger and CBOR datasets. They are listed so that nothing falls between datasets:

| Evaluation | Bytes | Owner |
|---|---|---|
| vkey witness | Ed25519 (strict) over the 32 raw bytes of Blake2b-256(original body bytes) | primitive here; tx id in the ledger dataset |
| Bootstrap witness | Ed25519 (strict) over the tx id, **plus** the address root: Blake2b-224(SHA3-256(CBOR of [address type, [0, key ‖ chain code], attributes])) must equal the spent Byron address's root, with the witness's attributes used as given (*to pin*) | a family here (`bootstrap-root`, planned): it is pure hashing with a non-obvious construction |
| Key hashes and required signers | Blake2b-224 of the 32-byte key | ledger |
| Script hashes | Blake2b-224(language tag ‖ script bytes); the tags of native scripts and each Plutus version (*to pin* for Dijkstra) | known answers here, planned |
| Datum hash, auxiliary data hash | Blake2b-256 of original bytes | ledger, CBOR |
| Script data (integrity) hash | Blake2b-256(redeemers ‖ datums ‖ language views); the language view of Plutus V1 is encoded differently from later versions; when no hash is expected | ledger: an encoding question, not a crypto one |
| Pool registration's VRF key hash | Stored, not checked as a point | ledger |
| Conway governance anchors | A hash stored, never checked on chain | — |

## 4. Plutus builtins

The builtins are part of the Plutus evaluator, which an implementation may provide more than once (its own
evaluator, and a second VM with its own native crypto backends). Each builtin has a **verdict profile** and an
**error profile**. Input that does not parse is an *evaluation failure*, not `False`. The program-level
behaviour (costs, error propagation) belongs to the Plutus datasets; the primitive verdicts belong here, so a
second evaluator can be checked primitive by primitive.

| Builtin (from; *to pin* per builtin: the Plutus version and protocol version) | Verdict profile | Error profile and edge cases | Status |
|---|---|---|---|
| `verifyEd25519Signature` (V1) | § 1.1, strict: plutus-core 1.70.0.0 has one implementation, through cardano-crypto-class `Ed25519DSIGN`. Its semantics variants D and E differ only in how the message argument is typed (`CByteString`, *to pin*), not in the verdict | key ≠ 32 or signature ≠ 64 bytes: error. Messages of any length, chosen by the script author | planned: § 1.1's cases recast as builtin calls, plus wrong lengths |
| `verifyEcdsaSecp256k1Signature` (V2, PV 7) | libsecp256k1 0.3.2 | Key: a 33-byte compressed SEC1 point that must parse (else error). Message: exactly 32 bytes (else error). Signature: 64-byte compact (r, s). **High-S is `False`** (libsecp256k1 accepts only normalised low-S). r or s of zero or at least n; a key not on the curve (*to pin*: plutus-core `Crypto/Secp256k1.hs`) | planned (Wycheproof secp256k1 sets, projected through the rules) |
| `verifySchnorrSecp256k1Signature` (V2, PV 7) | BIP-340 via libsecp256k1 | 32-byte x-only key that must lift (else error); 64-byte signature; message of any length (*to pin*); BIP-340's own test vectors | planned |
| `sha2_256`, `sha3_256`, `blake2b_256` (V1); `blake2b_224`, `keccak_256` (V3); `ripemd_160` (V3) | as named | Keccak vs SHA3; empty input; block-size multiples | planned |
| BLS12-381 G1 and G2: `add`, `neg`, `scalarMul`, `equal`, `compress`, `uncompress`, `hashToGroup`; `millerLoop`, `mulMlResult`, `finalVerify` (V3); `multiScalarMul` (*to pin*: version) | blst 0.3.15 | Uncompress: the flag bits (compression, infinity, sign), infinity with non-zero payload, x ≥ p, a point off the curve, **a point not in the subgroup**: each is an error. `hashToGroup` with a DST over 255 bytes: error; empty DST; binary DSTs. `scalarMul` with negative and very large scalars (reduction mod r). `multiScalarMul` with unequal list lengths or empty lists (*to pin*). `finalVerify` on equal and unequal pairings | planned (Scarab holds pinned G1/G2 hash vectors for binary DSTs) |

## 5. The block producer's side

A producer's output has to be accepted by every other node's verifier. Where the algorithm is deterministic
(Ed25519 signing, draft-03 proving, Sum KES signing), its bytes can be compared outright:

| Evaluation | Edge cases | Status |
|---|---|---|
| VRF keypair from seed; proving | The vectors above; alphas of every length the chain uses | seeded `vrf-draft03-prove` (7) |
| Proving only on a won slot (output first, proof after) | The output computed alone must equal the proven one | seeded through proof-to-output |
| KES key generation, evolution, signing at period t | Seed expansion; the first and last periods; signing after evolution across every level boundary | partly seeded; planned |
| Operational certificate issuance | The 48 signable bytes; counter increments | seeded (`signable` is part of the expected output) |
| Ed25519 key from seed (RFC 8032), Byron extended keys | Clamping; the chain code | planned (RFC 8032 known answers) |
| Key and certificate file formats (text envelopes, `cborHex`, the Sum KES signing key's layout) | Interoperability with the reference's operator tooling | planned as known answers; formats belong with operator tooling |

## 6. Bootstrap, genesis and operations

| Evaluation | Note | Status |
|---|---|---|
| Shelley, Alonzo, Conway (and Dijkstra) genesis hashes | Blake2b-256 of the file's bytes as they are; a node checks each against its configuration | planned (known answers) |
| **Byron genesis hash** | Blake2b-256 of the **canonical JSON** of the Byron genesis, not of its bytes (*to pin*) | planned: a classic porting trap |
| AVVM redeem keys in the Byron genesis | Base64url-encoded Ed25519 keys turned into redeem addresses | planned |
| Mithril snapshot certificates | Mithril's aggregate signatures, verified when a node bootstraps from Mithril rather than from genesis | out of scope for the node's own verdicts. A node that bootstraps this way skips Byron verification, and its conformance claim should say so |
| KES agent protocol | KES signing keys and operational certificates exchanged with an agent | adjacent: an operator-interface dataset |
| Node-to-node and node-to-client protocols | No cryptographic authentication or encryption on the wire today | none |

## 7. Upcoming and network-specific

| Item | What to inventory | Status |
|---|---|---|
| Dijkstra era | New Plutus version and builtins; witnesses for any new transaction structure (which body bytes each signature covers); script language tag | to inventory from the Dijkstra CDDL and Plutus release at the hard-fork release |
| Leios (testnet builds) | BLS12-381 votes and certificates (the signature variant, the aggregation, the encodings, the DSTs); committee selection and its VRF-based local sortition (its input and threshold); endorser-block hashes | to inventory at the testnet's pinned build |
| Peras | Certificates and votes | when specified |
| VRF draft-13, batch-compatible | Present in both release binaries, unused today; if adopted, a proof format and an output that differ from draft-03 | planned as a separate family once a use is pinned |

## 8. Not testable with vectors

| Property | Why not | What would test it |
|---|---|---|
| Constant-time signing, proving and KES evolution | Time is not an output | dudect-style statistical timing tests; review |
| KES forward security (old periods erased, memory locked) | Erasure leaves no output | inspection; memory forensics on a running producer |
| Key-generation randomness | Its output is meant to be unpredictable | the producer's RNG source, reviewed |
| Resource bounds (very long messages, huge scalars) | The verdict is fixed; the cost is the point | benchmarks, and the Plutus cost-model datasets |

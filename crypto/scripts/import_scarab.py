#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the seed of the crypto dataset from the reference observations a Scarab commit holds.

    python3 -I crypto/scripts/import_scarab.py --scarab PATH --rev COMMIT --libsodium LIB [--out crypto/dataset]

Every file is read with `git show COMMIT:path` from the Scarab repository at PATH, so the result depends on the
commit alone, never on a working tree. Only rows whose verdict came from the reference are imported. Scarab's own
answers are never an expected value here.

`--libsodium` names the `libsodium.so` that the `cardano-node` of the official cardano-node 11.1.3 container image
loads (`ghcr.io/intersectmbo/cardano-node@sha256:b863d575...`, at
`/nix/store/1dnjshik...-libsodium-vrf-1.0.18/lib/libsodium.so.23.3.0`; see `crypto/dataset/oracles.json`, oracle
`libsodium-vrf-1.0.18-image-11.1.3`). Every row whose verdict is libsodium's
(strict Ed25519, VRF verification, proof to output, proving, the operational certificate's signature, the Praos VRF
certificate, the Blake2b of the VRF input and of the derived values) is run again through that library, and the
import stops on any disagreement with the recorded verdict. The library's SHA-256 must be the one in the oracle
table, so a run against another build cannot silently stand in for it.

Each case lists the releases its expected value was observed on (`releases`) and those it is argued for without
observation (`inferred_releases`: identical sources or identical compiled code, as `oracles.json` says).
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import subprocess
import sys
from pathlib import Path

LIBSODIUM_SHA256 = "f1ea605c3d4736939ea220c79be559b8a05a99849cf13a4e652dfd98d46ace4d"
OBSERVED_1113 = ["11.1.3"]
BOTH = ["11.1.3", "11.2.4"]
NATIVE = "libsodium-vrf-1.0.18-image-11.1.3"
LENGTH = "cardano-crypto-class-length-source"


class ImportError_(RuntimeError):
    pass


def git_show(repo: Path, rev: str, path: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "show", f"{rev}:{path}"], check=True, capture_output=True,
                          text=True).stdout


def tsv(text: str) -> list[list[str]]:
    # A row's empty trailing field (an empty message) is kept: split on tabs only, strip only the newline.
    return [line.split("\t") for line in text.split("\n") if line != ""]


class Sodium:
    def __init__(self, path: Path):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != LIBSODIUM_SHA256:
            raise ImportError_(f"{path}: sha256 {digest} is not the release's libsodium {LIBSODIUM_SHA256}")
        self.lib = ctypes.CDLL(str(path))
        if self.lib.sodium_init() < 0:
            raise ImportError_("sodium_init failed")
        self.calls = 0

    def ed25519_verify(self, pk: bytes, sig: bytes, msg: bytes) -> bool:
        self.calls += 1
        return self.lib.crypto_sign_ed25519_verify_detached(sig, msg, ctypes.c_ulonglong(len(msg)), pk) == 0

    def vrf_verify(self, pk: bytes, proof: bytes, alpha: bytes) -> bytes | None:
        self.calls += 1
        out = ctypes.create_string_buffer(64)
        ok = self.lib.crypto_vrf_ietfdraft03_verify(out, pk, proof, alpha, ctypes.c_ulonglong(len(alpha)))
        return out.raw if ok == 0 else None

    def vrf_proof_to_hash(self, proof: bytes) -> bytes | None:
        self.calls += 1
        out = ctypes.create_string_buffer(64)
        return out.raw if self.lib.crypto_vrf_ietfdraft03_proof_to_hash(out, proof) == 0 else None

    def vrf_keypair_from_seed(self, seed: bytes) -> tuple[bytes, bytes]:
        self.calls += 1
        pk, sk = ctypes.create_string_buffer(32), ctypes.create_string_buffer(64)
        if self.lib.crypto_vrf_ietfdraft03_keypair_from_seed(pk, sk, seed) != 0:
            raise ImportError_("keypair_from_seed failed")
        return pk.raw, sk.raw

    def vrf_prove(self, sk: bytes, alpha: bytes) -> bytes:
        self.calls += 1
        proof = ctypes.create_string_buffer(80)
        if self.lib.crypto_vrf_ietfdraft03_prove(proof, sk, alpha, ctypes.c_ulonglong(len(alpha))) != 0:
            raise ImportError_("prove failed")
        return proof.raw

    def blake2b(self, data: bytes, size: int = 32) -> bytes:
        self.calls += 1
        out = ctypes.create_string_buffer(size)
        if self.lib.crypto_generichash(out, ctypes.c_size_t(size), data, ctypes.c_ulonglong(len(data)), None,
                                       ctypes.c_size_t(0)) != 0:
            raise ImportError_("crypto_generichash failed")
        return out.raw


def check(condition: bool, what: str) -> None:
    if not condition:
        raise ImportError_(f"the release library disagrees with the recorded verdict: {what}")


def case(family, cid, operation, context, inp, expected, tags, reach, oracle, releases, source, inferred=()):
    return {"id": f"{family}/{cid}", "family": family, "operation": operation, "context": context, "input": inp,
            "expected": expected, "tags": tags, "reachability": reach, "oracle": oracle, "releases": list(releases),
            "inferred_releases": list(inferred), "source": source}


# ---------------------------------------------------------------- Ed25519, Shelley and later (strict libsodium)

STRICT_KIND_TAGS = {
    "upstream-sodium-known-answer": ["known-answer"],
    "upstream-sodium-non-COMPAT-S-plus-L": ["s-non-canonical", "s-plus-l"],
    "upstream-wycheproof-valid": ["wycheproof"],
    "upstream-wycheproof-invalid": ["wycheproof"],
    "published-adversarial-target-observation": ["speccheck"],
    "accepted-ledger-setup-witness": ["ledger-witness"],
    "rejected-ledger-transaction-signature-observation": ["ledger-witness"],
}


def ed25519_strict(repo, rev, sodium):
    rows = tsv(git_show(repo, rev, "fixtures/witness/vectors.tsv"))
    status = {r[0]: r for r in tsv(git_show(repo, rev, "fixtures/witness/status.tsv"))[1:]}
    out = []
    for cid, pk, sig, *rest in rows:
        msg = rest[0] if rest else ""
        st = status[cid]
        kind, result = st[2], st[3]
        tags = list(STRICT_KIND_TAGS.get(kind, [kind]))
        if cid.startswith("speccheck-"):
            tags.append(cid)
        if result == "MalformedSignatureLength":
            expected = {"outcome": "malformed"}
            tags.append("wrong-length")
            reach = "decoder"
        else:
            accept = result == "SignatureVerified"
            check(sodium.ed25519_verify(bytes.fromhex(pk), bytes.fromhex(sig), bytes.fromhex(msg)) == accept,
                  f"ed25519-strict {cid}")
            expected = {"outcome": "accept" if accept else "reject"}
            reach = "chain"
        out.append(case("ed25519-strict", cid, "ed25519.verify", {"profile": "shelley-strict"},
                        {"public_key": pk, "signature": sig, "message": msg}, expected, tags, reach,
                        NATIVE if reach == "chain" else LENGTH,
                        OBSERVED_1113 if reach == "chain" else [], f"scarab:fixtures/witness ({kind})",
                        ["11.2.4"] if reach == "chain" else BOTH))
    return out


# ---------------------------------------------------------------- Ed25519, Byron (ed25519-donna)

def byron_tags(cid: str) -> list[str]:
    tags = []
    for marker, tag in [("s-plus-L", "s-plus-l"), ("order1", "small-order-a"), ("order2", "small-order-a"),
                        ("order4", "small-order-a"), ("order8", "small-order-a"), ("a-mixed", "mixed-order-a"),
                        ("y-p-plus", "a-non-canonical-y"), ("off-curve", "a-off-curve"), ("r-", "r-encoding"),
                        ("control", "control"), ("x0", "a-x-zero"), ("seeded", "seeded-mixture")]:
        if marker in cid:
            tags.append(tag)
    return tags or ["byron-generated"]


def ed25519_byron(repo, rev):
    out = []
    for vectors, verdicts, src in [("generated.tsv", "reference-generated.tsv", "witness-byron/generated"),
                                   (None, "reference-witness-vectors.tsv", "witness (strict corpus)")]:
        rows = tsv(git_show(repo, rev, f"fixtures/witness-byron/{vectors}" if vectors else
                            "fixtures/witness/vectors.tsv"))
        verdict = {r[0]: r for r in tsv(git_show(repo, rev, f"fixtures/witness-byron/{verdicts}"))}
        for cid, pk, sig, *rest in rows:
            msg = rest[0] if rest else ""
            _, vkey, redeem = verdict[cid]
            if vkey != redeem:
                raise ImportError_(f"byron {cid}: the vkey and redeem paths differ ({vkey}, {redeem})")
            outcome = {"accept": "accept", "reject": "reject", "size": "malformed"}[vkey]
            prefix = "" if vectors else "strict-corpus-"
            tags = byron_tags(cid) if vectors else ["strict-corpus-replay"] + (
                ["s-plus-l"] if "S-plus-L" in cid else [])
            out.append(case("ed25519-byron", prefix + cid, "ed25519.verify", {"profile": "byron-donna"},
                            {"public_key": pk, "signature": sig, "message": msg}, {"outcome": outcome}, tags,
                            "chain" if outcome != "malformed" else "decoder", "byron-donna-11.1.3", ["11.1.3"],
                            f"scarab:fixtures/{src}"))
    return out


# ---------------------------------------------------------------- VRF draft-03

def vrf_tags(cid: str) -> list[str]:
    for marker, tag in [("bitflip", "bit-flip"), ("-bit-", "bit-flip"), ("scalar", "s-non-canonical"),
                        ("point", "point-boundary"), ("malformed", "wrong-length"), ("len", "wrong-length")]:
        if marker in cid:
            return [tag]
    return ["known-answer"] if cid in ("v0", "v1", "v2") else ["mutation"]


def vrf_verify(repo, rev, sodium):
    rows = tsv(git_show(repo, rev, "fixtures/vrf/vectors.tsv"))
    expected = dict(tsv(git_show(repo, rev, "fixtures/vrf/expected.tsv")))
    out = []
    for cid, pk, proof, *rest in rows:
        alpha = rest[0] if rest else ""
        if "NULL" in (pk, proof, alpha):
            # A C null pointer for an argument tests the native ABI, not the protocol: no chain input and no
            # language-neutral encoding can carry one. Not imported.
            continue
        verdict = expected[cid]
        if verdict == "MALFORMED":
            exp, reach, oracle = {"outcome": "malformed"}, "decoder", LENGTH
        else:
            got = sodium.vrf_verify(bytes.fromhex(pk), bytes.fromhex(proof), bytes.fromhex(alpha))
            if verdict.startswith("VALID:"):
                check(got is not None and got.hex() == verdict[6:], f"vrf {cid}")
                exp = {"outcome": "accept", "output": verdict[6:]}
            else:
                check(got is None, f"vrf {cid}")
                exp = {"outcome": "reject"}
            reach, oracle = "chain", NATIVE
        observed = oracle == NATIVE
        out.append(case("vrf-draft03-verify", cid, "vrf.draft03.verify", {},
                        {"public_key": pk, "proof": proof, "alpha": alpha}, exp, vrf_tags(cid), reach, oracle,
                        OBSERVED_1113 if observed else [], "scarab:fixtures/vrf",
                        ["11.2.4"] if observed else BOTH))
    return out


def vrf_proof_to_output(repo, rev, sodium):
    rows = dict(tsv(git_show(repo, rev, "fixtures/vrf-proof-to-hash/cases.tsv")))
    results = dict(tsv(git_show(repo, rev, "fixtures/vrf-proof-to-hash/sodium-results.tsv")))
    out = []
    for cid, proof in rows.items():
        got = sodium.vrf_proof_to_hash(bytes.fromhex(proof))
        res = results[cid]
        if res.startswith("Output:"):
            check(got is not None and got.hex() == res[7:], f"proof-to-hash {cid}")
            exp = {"outcome": "accept", "output": res[7:]}
        else:
            check(got is None, f"proof-to-hash {cid}")
            exp = {"outcome": "reject"}
        change = cid.split("/", 1)[1]
        out.append(case("vrf-draft03-proof-to-output", cid.replace("/", "."), "vrf.draft03.proof_to_output", {},
                        {"proof": proof}, exp, [change], "prover", NATIVE, OBSERVED_1113,
                        "scarab:fixtures/vrf-proof-to-hash", ["11.2.4"]))
    return out


VRF_VECTORS = ["vrf_ver03_generated_1", "vrf_ver03_generated_2", "vrf_ver03_generated_3", "vrf_ver03_generated_4",
               "vrf_ver03_standard_10", "vrf_ver03_standard_11", "vrf_ver03_standard_12"]


def vrf_prove(repo, rev, sodium):
    out = []
    for name in VRF_VECTORS:
        fields = {}
        for line in git_show(repo, rev, f"fixtures/vrf-cardano-base/{name}").splitlines():
            key, _, value = line.partition(": ")
            fields[key] = value.strip()
        alpha = "" if fields["alpha"] == "empty" else fields["alpha"]
        seed = bytes.fromhex(fields["sk"])
        pk, sk = sodium.vrf_keypair_from_seed(seed)
        check(pk.hex() == fields["pk"], f"{name} pk")
        proof = sodium.vrf_prove(sk, bytes.fromhex(alpha))
        check(proof.hex() == fields["pi"], f"{name} pi")
        check(sodium.vrf_proof_to_hash(proof).hex() == fields["beta"], f"{name} beta")
        out.append(case("vrf-draft03-prove", name, "vrf.draft03.prove", {},
                        {"seed": fields["sk"], "alpha": alpha},
                        {"outcome": "accept", "public_key": fields["pk"], "proof": fields["pi"],
                         "output": fields["beta"]},
                        ["ietf-draft03-example" if "standard" in name else "cardano-base-generated"], "prover",
                        NATIVE, OBSERVED_1113, f"cardano-base 060819b5 test_vectors/{name}", ["11.2.4"]))
    return out


# ---------------------------------------------------------------- Praos VRF input, certificate, derived values

def praos_input(repo, rev, sodium):
    out = []
    for i, (slot, nonce, alpha) in enumerate(tsv(git_show(repo, rev, "fixtures/praos/alpha.tsv"))):
        nonce_bytes = b"" if nonce == "NEUTRAL" else bytes.fromhex(nonce)
        check(sodium.blake2b(int(slot).to_bytes(8, "big") + nonce_bytes).hex() == alpha, f"alpha {slot} {nonce}")
        tags = ["neutral-nonce"] if nonce == "NEUTRAL" else []
        if int(slot) >= 2 ** 63:
            tags.append("slot-high-bit")
        out.append(case("praos-vrf-input", f"{i:02d}-slot-{slot}", "praos.vrf_input",
                        {"protocol": "praos"},
                        {"slot": slot, "epoch_nonce": None if nonce == "NEUTRAL" else nonce},
                        {"outcome": "accept", "alpha": alpha}, tags or ["control"], "chain",
                        "praos-source-blake2b", [], "scarab:fixtures/praos/alpha.tsv", BOTH))
    return out


def praos_certificate(repo, rev, sodium):
    out = []
    for cid, slot, nonce, pk, proof, claimed, alpha, verdict in tsv(
            git_show(repo, rev, "fixtures/praos/certificates.tsv")):
        nonce_bytes = b"" if nonce == "NEUTRAL" else bytes.fromhex(nonce)
        derived = sodium.blake2b(int(slot).to_bytes(8, "big") + nonce_bytes).hex()
        check(derived == alpha, f"praos certificate {cid} alpha")
        got = sodium.vrf_verify(bytes.fromhex(pk), bytes.fromhex(proof), bytes.fromhex(alpha))
        if verdict.startswith("VERIFIED:"):
            check(got is not None and got.hex() == verdict[9:] == claimed, f"praos certificate {cid}")
            exp = {"outcome": "accept", "output": claimed}
        elif verdict == "OUTPUT_MISMATCH":
            check(got is not None and got.hex() != claimed, f"praos certificate {cid}")
            exp = {"outcome": "reject", "reason": "output-mismatch"}
        else:
            check(got is None, f"praos certificate {cid}")
            exp = {"outcome": "reject", "reason": "proof-rejected"}
        out.append(case("praos-vrf-certificate", cid.replace("/", "."), "praos.vrf_certificate.verify",
                        {"protocol": "praos"},
                        {"slot": slot, "epoch_nonce": None if nonce == "NEUTRAL" else nonce, "vrf_public_key": pk,
                         "proof": proof, "claimed_output": claimed},
                        exp, [cid.split("/")[1]], "chain", "praos-source-blake2b", [],
                        "scarab:fixtures/praos/certificates.tsv (Amaru preprod headers)", BOTH))
    return out


def praos_derived(vrf_cases, cert_cases, sodium):
    """The step from a verified VRF output to the leader value and the nonce contribution (Praos)."""
    out = []
    outputs = [(c["id"].split("/", 1)[1], c["expected"]["output"]) for c in vrf_cases + cert_cases
               if c["expected"].get("outcome") == "accept" and "output" in c["expected"]]
    for name, output in outputs:
        raw = bytes.fromhex(output)
        leader = sodium.blake2b(b"L" + raw)
        nonce = sodium.blake2b(sodium.blake2b(b"N" + raw))
        out.append(case("praos-vrf-derived", f"from-{name}", "praos.vrf_derived_values", {"protocol": "praos"},
                        {"vrf_output": output},
                        {"outcome": "accept", "leader_value": str(int.from_bytes(leader, "big")),
                         "leader_value_bytes": leader.hex(), "nonce_value": nonce.hex()},
                        ["range-2^256"], "chain", "praos-source-blake2b", [],
                        "cardano-ledger f649f975 cardano-protocol Praos/VRF.hs hashVRF, vrfLeaderValue, vrfNonceValue",
                        BOTH))
    return out


# ---------------------------------------------------------------- operational certificate signature

def opcert(repo, rev, sodium):
    out = []
    for cid, cold, hot, counter, start, sig, msg, verdict in tsv(
            git_show(repo, rev, "fixtures/opcert/certificates.tsv")):
        built = bytes.fromhex(hot) + int(counter).to_bytes(8, "big") + int(start).to_bytes(8, "big")
        check(built.hex() == msg, f"opcert {cid} message")
        accept = verdict == "VERIFIED"
        check(sodium.ed25519_verify(bytes.fromhex(cold), bytes.fromhex(sig), built) == accept, f"opcert {cid}")
        out.append(case("opcert-signature", cid.replace("/", "."), "opcert.verify_signature", {},
                        {"cold_verification_key": cold, "hot_kes_verification_key": hot, "counter": counter,
                         "kes_period": start, "signature": sig},
                        {"outcome": "accept" if accept else "reject", "signable": msg}, [cid.split("/")[1]], "chain",
                        "opcert-source-libsodium", [], "scarab:fixtures/opcert (Amaru preprod headers)", BOTH))
    return out


# ---------------------------------------------------------------- KES Sum6

def kes_verify(repo, rev):
    out = []
    for cid, vk, period, msg, sig, verdict in tsv(git_show(repo, rev, "fixtures/sum6/period-boundaries.tsv")):
        tags = ["period-boundary"]
        if int(period) >= 64:
            tags.append("period-beyond-tree")
        if int(period) >= 2 ** 32:
            tags.append("period-above-word32")
        # The OCERT rule admits relative periods below MaxKESEvolutions (62 on mainnet and the public testnets)
        # before KES verification, so only those can arrive in a header.
        reach = "chain" if int(period) < 62 else "api"
        out.append(case("kes-sum6-verify", cid, "kes.sum6.verify", {},
                        {"verification_key": vk, "period": period, "message": msg, "signature": sig},
                        {"outcome": "accept" if verdict == "VERIFIED" else "reject"}, tags, reach,
                        "cardano-crypto-class-2.6.0.0-kes", [], "scarab:fixtures/sum6/period-boundaries.tsv",
                        ["11.1.3"]))
    return out


def kes_keygen(repo, rev, sodium):
    out = []
    for name, r1, vk1, vk0, vk in tsv(git_show(repo, rev, "fixtures/kes-gen/vectors.tsv")):
        check(sodium.blake2b(bytes.fromhex(vk0) + bytes.fromhex(vk1)).hex() == vk, f"kes-gen {name} root")
        out.append(case("kes-sum6-keygen", name, "kes.sum5.verification_key_from_seed", {},
                        {"seed": r1}, {"outcome": "accept", "verification_key": vk1}, ["seed-expansion"], "prover",
                        "cardano-cli-11.1.3-keygen", ["11.1.3"], "scarab:fixtures/kes-gen"))
        out.append(case("kes-sum6-keygen", f"{name}-root", "kes.sum.root_from_children", {},
                        {"left": vk0, "right": vk1}, {"outcome": "accept", "verification_key": vk},
                        ["root-hash"], "chain", "cardano-cli-11.1.3-keygen", ["11.1.3"], "scarab:fixtures/kes-gen"))
    return out


# ---------------------------------------------------------------- leader threshold

def leader(repo, rev):
    out = []
    for line in git_show(repo, rev, "fixtures/reference/leader-threshold/cases.jsonl").splitlines():
        r = json.loads(line)
        rng = int(r["range"])
        protocol = "praos" if rng == 2 ** 256 else "tpraos"
        name = r["name"].replace("/", "_").replace(" ", ".").replace("=", "-").replace("#", "")
        tags = [protocol]
        if r["activeNumerator"] == r["activeDenominator"]:
            tags.append("f-equals-1")
        if r["stakeNumerator"] == "0":
            tags.append("zero-stake")
        if r["outcome"] not in ("BELOW", "ABOVE"):
            tags.append(f"taylor-{r['outcome'].lower()}")
        out.append(case("leader-threshold", name, "praos.check_leader_value", {"protocol": protocol},
                        {"leader_value": r["value"], "range": r["range"],
                         "stake": {"numerator": r["stakeNumerator"], "denominator": r["stakeDenominator"]},
                         "active_slot_coefficient": {"numerator": r["activeNumerator"],
                                                     "denominator": r["activeDenominator"]}},
                        {"outcome": "accept", "leader": r["leader"],
                         "diagnostics": {"active_slot_log": r["activeSlotLog"], "taylor_outcome": r["outcome"],
                                         "taylor_steps": r["steps"]}},
                        tags, "chain", "cardano-ledger-f649f975-leader-harness", [],
                        "scarab:fixtures/reference/leader-threshold", ["11.1.3"]))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scarab", type=Path, required=True)
    ap.add_argument("--rev", required=True)
    ap.add_argument("--libsodium", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1] / "dataset")
    args = ap.parse_args()
    rev = subprocess.run(["git", "-C", str(args.scarab), "rev-parse", "--verify", args.rev + "^{commit}"],
                         check=True, capture_output=True, text=True).stdout.strip()
    sodium = Sodium(args.libsodium)
    vrf = vrf_verify(args.scarab, rev, sodium)
    certs = praos_certificate(args.scarab, rev, sodium)
    families = {
        "ed25519-strict": ed25519_strict(args.scarab, rev, sodium),
        "ed25519-byron": ed25519_byron(args.scarab, rev),
        "vrf-draft03-verify": vrf,
        "vrf-draft03-proof-to-output": vrf_proof_to_output(args.scarab, rev, sodium),
        "vrf-draft03-prove": vrf_prove(args.scarab, rev, sodium),
        "praos-vrf-input": praos_input(args.scarab, rev, sodium),
        "praos-vrf-certificate": certs,
        "praos-vrf-derived": praos_derived(vrf, certs, sodium),
        "opcert-signature": opcert(args.scarab, rev, sodium),
        "kes-sum6-verify": kes_verify(args.scarab, rev),
        "kes-sum6-keygen": kes_keygen(args.scarab, rev, sodium),
        "leader-threshold": leader(args.scarab, rev),
    }
    manifest = {"version": "0.1-draft", "imported_from": {"repository": "KD5UJC-XYZ/scarab", "commit": rev},
                "release_library_calls": sodium.calls, "families": {}}
    for family, cases in families.items():
        ids = [c["id"] for c in cases]
        if len(ids) != len(set(ids)):
            raise ImportError_(f"{family}: duplicate case ids")
        directory = args.out / family
        directory.mkdir(parents=True, exist_ok=True)
        data = "".join(json.dumps(c, sort_keys=True, separators=(",", ":")) + "\n" for c in cases).encode()
        (directory / "cases.jsonl").write_bytes(data)
        outcomes: dict[str, int] = {}
        for c in cases:
            outcomes[c["expected"]["outcome"]] = outcomes.get(c["expected"]["outcome"], 0) + 1
        manifest["families"][family] = {"file": f"{family}/cases.jsonl", "cases": len(cases), "outcomes": outcomes,
                                        "oracles": sorted({c["oracle"] for c in cases}),
                                        "sha256": hashlib.sha256(data).hexdigest()}
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    total = sum(f["cases"] for f in manifest["families"].values())
    print(f"{total} cases in {len(families)} families from {rev}; {sodium.calls} calls into the oracle library agreed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ImportError_ as e:
        print(f"import refused: {e}", file=sys.stderr)
        sys.exit(1)

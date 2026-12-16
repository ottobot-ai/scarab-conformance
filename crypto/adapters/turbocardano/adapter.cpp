// SPDX-License-Identifier: Apache-2.0
// Answers the crypto conformance dataset with TurboCardano's own code.
//
//   crypto-conformance-turbocardano <dataset-dir> <answers.jsonl>
//
// Each operation calls the function TurboCardano's validation path calls; README.md names them. Lengths are
// checked first, as the callers do, and a wrong one is `malformed`. An exception counts as a refusal (`reject`,
// with the message as the reason) only where it is caught below because TurboCardano's own caller treats it as
// one; any other exception, or invalid input data, is `error`. An input TurboCardano's types cannot express is
// `unsupported`, with the reason.

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/json.hpp>
#include <boost/json/src.hpp>
#include <boost/multiprecision/cpp_int.hpp>

extern "C" {
#   include <vrf03/vrf.h>
}
#include <turbo/cardano/kes.hpp>
#include <turbo/cardano/vrf.hpp>
#include <turbo/crypto/blake2b.hpp>
#include <turbo/crypto/ed25519.hpp>
#include <turbo/math/rational.hpp>

namespace json = boost::json;
using bytes = std::vector<uint8_t>;
using boost::multiprecision::cpp_int;

namespace {
    json::object outcome(const std::string &name, const std::string &reason = {})
    {
        json::object o { { "outcome", name } };
        if (!reason.empty())
            o["reason"] = reason;
        return o;
    }

    std::string to_hex(const uint8_t *data, const size_t size)
    {
        static constexpr char digits[] = "0123456789abcdef";
        std::string s(size * 2, '0');
        for (size_t i = 0; i < size; ++i) {
            s[2 * i] = digits[data[i] >> 4];
            s[2 * i + 1] = digits[data[i] & 0xF];
        }
        return s;
    }

    template <typename T>
    std::string to_hex(const T &b) { return to_hex(b.data(), b.size()); }

    // A fault of the dataset or the adapter, never a refusal by TurboCardano: answered `error`.
    struct adapter_fault: std::runtime_error {
        using std::runtime_error::runtime_error;
    };

    bytes hex(const json::object &input, const char *key)
    {
        const auto *v = input.if_contains(key);
        if (!v || !v->is_string())
            throw adapter_fault { std::string { "input field " } + key + " is not a string" };
        const auto s = std::string_view { v->as_string() };
        if (s.size() % 2 != 0)
            throw adapter_fault { std::string { "input field " } + key + " has an odd number of digits" };
        bytes out {};
        for (size_t i = 0; i < s.size(); i += 2) {
            uint8_t b = 0;
            const auto [end, ec] = std::from_chars(s.data() + i, s.data() + i + 2, b, 16);
            if (ec != std::errc {} || end != s.data() + i + 2)
                throw adapter_fault { std::string { "input field " } + key + " is not hex" };
            out.push_back(b);
        }
        return out;
    }

    turbo::buffer buf(const bytes &b) { return turbo::buffer { b.data(), b.size() }; }

    std::optional<uint64_t> word64(const json::value &v)
    {
        if (!v.is_string())
            return {};
        const auto s = std::string_view { v.as_string() };
        uint64_t n = 0;
        const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), n);
        if (ec != std::errc {} || p != s.data() + s.size())
            return {};
        return n;
    }

    std::optional<turbo::rational_u64> ratio(const json::value &v)
    {
        const auto n = word64(v.at("numerator"));
        const auto d = word64(v.at("denominator"));
        if (!n || !d)
            return {};
        return turbo::rational_u64 { *n, *d };
    }

    bytes big_endian(const cpp_int &value, const size_t size)
    {
        bytes out(size, 0);
        bytes raw {};
        export_bits(value, std::back_inserter(raw), 8, true);
        if (raw.size() > size)
            throw adapter_fault { "a leader value wider than its range" };
        std::copy(raw.begin(), raw.end(), out.end() - static_cast<std::ptrdiff_t>(raw.size()));
        return out;
    }

    json::object answer(const json::object &c)
    {
        const auto &input = c.at("input").as_object();
        const auto &context = c.at("context").as_object();
        const auto op = std::string { c.at("operation").as_string() };
        if (op == "ed25519.verify") {
            const auto pk = hex(input, "public_key"), sig = hex(input, "signature"), msg = hex(input, "message");
            if (pk.size() != 32 || sig.size() != 64)
                return outcome("malformed", "crypto::ed25519::verify checks the lengths");
            const bool ok = turbo::crypto::ed25519::verify(buf(sig), buf(pk), buf(msg));
            auto a = outcome(ok ? "accept" : "reject");
            if (context.at("profile") == "byron-donna")
                a["reason"] = "Byron: byron::block's header check calls crypto::ed25519::verify";
            return a;
        }
        if (op == "vrf.draft03.verify") {
            const auto pk = hex(input, "public_key"), proof = hex(input, "proof"), alpha = hex(input, "alpha");
            if (pk.size() != 32 || proof.size() != 80)
                return outcome("malformed", "vrf03_verify checks the lengths");
            // vrf03_verify takes the expected output and returns a bool; the vendored function it calls
            // returns the output, which this operation needs.
            turbo::cardano::vrf_result out {};
            if (crypto_vrf_ietfdraft03_verify(out.data(), pk.data(), proof.data(), alpha.data(), alpha.size()) != 0)
                return outcome("reject");
            auto a = outcome("accept");
            a["output"] = to_hex(out);
            return a;
        }
        if (op == "vrf.draft03.proof_to_output") {
            const auto proof = hex(input, "proof");
            if (proof.size() != 80)
                return outcome("malformed", "the proof is 80 bytes");
            turbo::cardano::vrf_result out {};
            if (crypto_vrf_ietfdraft03_proof_to_hash(out.data(), proof.data()) != 0)
                return outcome("reject");
            auto a = outcome("accept");
            a["output"] = to_hex(out);
            return a;
        }
        if (op == "vrf.draft03.prove") {
            const auto seed = hex(input, "seed"), alpha = hex(input, "alpha");
            if (seed.size() != 32)
                return outcome("malformed", "the seed is 32 bytes");
            turbo::cardano::vrf_skey sk {};
            turbo::cardano::vrf_vkey vk {};
            turbo::cardano::vrf03_create_from_seed(sk, vk, buf(seed));
            turbo::cardano::vrf_proof proof {};
            turbo::cardano::vrf_result out {};
            turbo::cardano::vrf03_prove(proof, out, sk, buf(alpha));
            auto a = outcome("accept");
            a["public_key"] = to_hex(vk);
            a["proof"] = to_hex(proof);
            a["output"] = to_hex(out);
            return a;
        }
        if (op == "praos.vrf_input" || op == "praos.vrf_certificate.verify") {
            const auto slot = word64(input.at("slot"));
            if (!slot)
                return outcome("unsupported", "a slot beyond Word64");
            if (!input.at("epoch_nonce").is_string())
                return outcome("unsupported", "vrf_make_input takes a 32-byte nonce");
            const auto nonce = hex(input, "epoch_nonce");
            const auto alpha = turbo::cardano::vrf_make_input(*slot, buf(nonce));
            if (op == "praos.vrf_input") {
                auto a = outcome("accept");
                a["alpha"] = to_hex(alpha);
                return a;
            }
            const auto pk = hex(input, "vrf_public_key"), proof = hex(input, "proof"),
                claimed = hex(input, "claimed_output");
            if (pk.size() != 32 || proof.size() != 80 || claimed.size() != 64)
                return outcome("malformed", "vrf03_verify checks the lengths");
            if (!turbo::cardano::vrf03_verify(buf(claimed), buf(pk), buf(proof), alpha))
                return outcome("reject");
            auto a = outcome("accept");
            a["output"] = to_hex(claimed);
            return a;
        }
        if (op == "praos.vrf_derived_values") {
            const auto out = hex(input, "vrf_output");
            const auto leader = turbo::cardano::vrf_leader_value(buf(out));
            const auto nonce = turbo::cardano::vrf_nonce_value(buf(out));
            cpp_int n {};
            import_bits(n, leader.begin(), leader.end(), 8, true);
            auto a = outcome("accept");
            a["leader_value"] = n.str();
            a["leader_value_bytes"] = to_hex(leader);
            a["nonce_value"] = to_hex(nonce);
            return a;
        }
        if (op == "praos.check_leader_value") {
            const auto f = ratio(input.at("active_slot_coefficient"));
            const auto stake = ratio(input.at("stake"));
            if (!f || !stake)
                return outcome("unsupported", "rational_u64 holds numerators and denominators of 64 bits");
            const cpp_int range { std::string { input.at("range").as_string() } };
            const size_t size = range == (cpp_int { 1 } << 256) ? 32 : 64;
            const auto value = big_endian(cpp_int { std::string { input.at("leader_value").as_string() } }, size);
            // vrf_leader_is_eligible reads a 32-byte value against 2^256 (Praos) and a 64-byte one against
            // 2^512 (TPraos), as validator.cpp passes them.
            auto a = outcome("accept");
            a["leader"] = turbo::cardano::vrf_leader_is_eligible(buf(value), *f, *stake);
            return a;
        }
        if (op == "opcert.verify_signature") {
            const auto counter = word64(input.at("counter")), period = word64(input.at("kes_period"));
            if (!counter || !period)
                return outcome("unsupported", "a counter or period beyond Word64");
            const auto cold = hex(input, "cold_verification_key"), hot = hex(input, "hot_kes_verification_key"),
                sig = hex(input, "signature");
            if (cold.size() != 32 || hot.size() != 32 || sig.size() != 64)
                return outcome("malformed", "block_kes_signature::verify checks the lengths");
            // The bytes block_kes_signature::verify (cardano/common/common.cpp) builds and verifies.
            bytes signable(hot);
            for (int i = 7; i >= 0; --i) signable.push_back(static_cast<uint8_t>(*counter >> (8 * i)));
            for (int i = 7; i >= 0; --i) signable.push_back(static_cast<uint8_t>(*period >> (8 * i)));
            if (!turbo::crypto::ed25519::verify(buf(sig), buf(cold), buf(signable)))
                return outcome("reject");
            auto a = outcome("accept");
            a["signable"] = to_hex(signable);
            return a;
        }
        if (op == "kes.sum6.verify") {
            const auto period = word64(input.at("period"));
            if (!period)
                return outcome("unsupported", "a period beyond Word64");
            const auto vk = hex(input, "verification_key"), sig = hex(input, "signature"), msg = hex(input, "message");
            if (vk.size() != 32 || sig.size() != turbo::cardano::kes_signature<6>::size())
                return outcome("malformed", "the lengths");
            const turbo::cardano::kes_signature<6> s { buf(sig) };
            try {
                return outcome(s.verify(*period, turbo::cardano::kes_vkey_span { vk.data(), 32 }, buf(msg)) ? "accept" : "reject");
            } catch (const turbo::error &e) {
                // On the block path chunk-registry.cpp catches this and refuses the block.
                return outcome("reject", std::string { "turbo::error, a refusal on the block path: " } + e.what());
            }
        }
        if (op == "kes.sum5.verification_key_from_seed") {
            const auto seed = hex(input, "seed");
            if (seed.size() != 32)
                return outcome("malformed", "the seed is 32 bytes");
            const turbo::cardano::kes::secret<5> sk { buf(seed) };
            auto a = outcome("accept");
            a["verification_key"] = to_hex(sk.vkey());
            return a;
        }
        if (op == "kes.sum.root_from_children") {
            const auto left = hex(input, "left"), right = hex(input, "right");
            bytes both(left);
            both.insert(both.end(), right.begin(), right.end());
            // The hash kes_signature::verify computes over the two child keys.
            const auto root = turbo::crypto::blake2b::digest<turbo::crypto::blake2b::hash_32>(buf(both));
            auto a = outcome("accept");
            a["verification_key"] = to_hex(root);
            return a;
        }
        return outcome("unsupported", "operation " + op);
    }
}

int main(const int argc, const char **argv)
{
    if (argc != 3) {
        std::cerr << "usage: crypto-conformance-turbocardano <dataset-dir> <answers.jsonl>\n";
        return 2;
    }
    std::vector<std::filesystem::path> files {};
    for (const auto &e: std::filesystem::directory_iterator { argv[1] })
        if (std::filesystem::exists(e.path() / "cases.jsonl"))
            files.emplace_back(e.path() / "cases.jsonl");
    std::ranges::sort(files);
    std::ofstream out { argv[2] };
    size_t count = 0;
    for (const auto &file: files) {
        std::ifstream in { file };
        for (std::string line; std::getline(in, line);) {
            const auto c = json::parse(line).as_object();
            json::object a {};
            try {
                a = answer(c);
            } catch (const std::exception &e) {
                // Every refusal TurboCardano signals by exception is caught where it is called, above; anything
                // reaching here is a fault, of the adapter or of the node.
                a = outcome("error", std::string { "exception: " } + e.what());
            }
            a["id"] = c.at("id");
            out << json::serialize(a) << '\n';
            ++count;
        }
    }
    std::cerr << count << " answers\n";
    return 0;
}

#pragma once

#include <algorithm>
#include <numeric>
#include <span>
#include <string_view>

#include <ligetron/core/hybrid/common.hpp>
#include <ligetron/core/preprocessing/transcript.hpp>
#include <util/csprng.hpp>
#include <util/portable_sample.hpp>

namespace ligero::core::hybrid {

using transcript = preprocessing::transcript<vm::zkp::sha256>;
using domain = transcript::domain;

// Explicit little-endian limbs make the new protocol independent of host endian.
inline void append_words(transcript& t, std::span<const uint32_t> words) {
    std::vector<uint8_t> bytes;
    bytes.reserve(8 + words.size() * 4);
    const uint64_t size = words.size();
    for (unsigned i = 0; i < 8; ++i) bytes.push_back(size >> (8 * i));
    for (auto word : words)
        for (unsigned i = 0; i < 4; ++i) bytes.push_back(word >> (8 * i));
    t << vm::zkp::byte_view(bytes);
}

inline transcript statement_transcript(const relation& rel) {
    transcript t(domain{"ligetron.hybrid.groth16.v1"});
    // id authenticates the entire canonical manifest, including the public
    // statement, matrix, verification key, dimensions, and witness layout.
    t << domain{"trusted relation"} << rel.id;
    return t;
}

template <typename Field>
Field challenge(const transcript& prefix, std::string_view label) {
    auto t = prefix;
    t << domain{label};
    vm::field_random_generator<Field, vm::mpz_random_engine> generate(t.state());
    Field result;
    do { result = generate(); } while (result == Field{0u});
    return result;
}

template <typename Field>
Field bind_stage1(transcript& t, const proof& p) {
    t << domain{"stage 1 commitment"} << p.stage1_root;
    return challenge<Field>(t, "relation challenge r");
}

template <typename Field>
challenges<Field> bind_stage2(transcript& t, const proof& p, const Field& r) {
    t << domain{"stage 2 commitment"} << p.stage2_root;
    append_words(t, p.instance_sum);
    return {r, challenge<Field>(t, "column challenge s"),
            challenge<Field>(t, "stage 1 code challenge"),
            challenge<Field>(t, "stage 2 code challenge"),
            challenge<Field>(t, "witness quadratic challenge")};
}

inline std::vector<uint32_t> bind_tests_and_sample(transcript& t, const relation& rel,
                                                 const proof& p) {
    t << domain{"derived rows and shared value"};
    append_words(t, p.code1);
    append_words(t, p.code2);
    append_words(t, p.linear);
    append_words(t, p.quadratic);
    append_words(t, p.fingerprint);
    append_words(t, p.v);
    t << domain{"column sampling"};
    if (rel.sample_size == 0 || rel.sample_size >= rel.codeword_size)
        throw std::invalid_argument("Invalid hybrid sampling parameters");
    std::vector<uint32_t> candidates(rel.codeword_size), indices;
    std::iota(candidates.begin(), candidates.end(), 0u);
    vm::mpz_random_engine random(t.state());
    vm::portable_sample(candidates.begin(), candidates.end(), std::back_inserter(indices),
                        rel.sample_size, random);
    std::ranges::sort(indices);
    return indices;
}

} // namespace ligero::core::hybrid

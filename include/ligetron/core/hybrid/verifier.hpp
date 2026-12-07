#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

#include <ligetron/core/hybrid/common.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/power_sequence.hpp>
#include <ligetron/ntt/reed_solomon.hpp>
#include <util/log.hpp>

namespace ligero::core::hybrid {
namespace validation {

inline void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

inline bool hex_digest(const std::string& value) {
    return value.size() == 64 && std::ranges::all_of(value, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

inline void relation_shape(const relation& rel) {
    if (rel.masked_columns) {
        require(rel.columns_protocol && rel.hash=="poseidon1" && rel.public_input_count,
                "Masked columns require dynamic Poseidon inputs");
        require(rel.coset_shift=="5","Unsupported masked encoding coset");
        ff::bn254fr power;
        ff::bn254fr::powm_ui(power,ff::bn254fr{5u},rel.codeword_size);
        require(power!=ff::bn254fr{1u},"Encoding coset intersects message domain");
    } else require(rel.coset_shift=="1","Legacy relation cannot select a coset");
    require(rel.public_input_count <= 64 && rel.public_input_count <= rel.relation_rows &&
                (!rel.public_input_count || (rel.columns_protocol && rel.hash == "poseidon1")),
            "Invalid dynamic public input relation");
    require(std::has_single_bit(rel.packing_size) && rel.sample_size > 0 &&
                rel.sample_size < rel.packing_size &&
                uint64_t(rel.packing_size) * 4 == rel.codeword_size &&
                rel.security_level > 0 && rel.relation_rows > 0,
            "Invalid hybrid relation dimensions");
    require(!rel.layout.empty(), "Missing hybrid witness layout");
    uint64_t rows = 0;
    for (uint32_t kind : rel.layout) {
        require(kind == 1 || kind == 3, "Invalid hybrid witness layout kind");
        rows += kind;
    }
    require(rows * (rel.packing_size - rel.sample_size) + 1 == rel.columns,
            "Hybrid layout does not match matrix columns");
    require(hex_digest(rel.id) && hex_digest(rel.matrix_digest) && hex_digest(rel.vk_digest),
            "Invalid hybrid setup identity");
    require(!rel.statement.empty(), "Missing hybrid public statement");
}

inline void sampling(const std::vector<uint32_t>& indices, const relation& rel) {
    require(indices.size() == rel.sample_size && std::ranges::is_sorted(indices) &&
                std::adjacent_find(indices.begin(), indices.end()) == indices.end() &&
                std::ranges::all_of(indices, [&](uint32_t i) { return i < rel.codeword_size; }),
            "Invalid hybrid sample indices");
}

inline std::vector<size_t> sibling_positions(const std::vector<uint32_t>& indices,
                                             size_t tree_size) {
    std::vector<size_t> positions;
    std::unordered_set<size_t> known(indices.begin(), indices.end());
    size_t start = tree_size / 2, end = tree_size;
    while (start > 0) {
        std::unordered_set<size_t> upper;
        for (size_t left = start; left < end; left += 2) {
            const size_t local = left - start;
            const bool a = known.contains(local), b = known.contains(local + 1);
            if (a || b) upper.insert(local / 2);
            if (a != b) positions.push_back(a ? left + 1 : left);
        }
        known = std::move(upper);
        start = (start - 1) / 2;
        end = (end - 1) / 2;
    }
    std::ranges::sort(positions);
    return positions;
}

inline void opening(const decommitment& value, const relation& rel,
                    const std::vector<uint32_t>& indices) {
    require(value.size() == 2 * size_t(rel.codeword_size) - 1 &&
                value.known_index() == indices,
            "Hybrid opening does not match sampling parameters");
    const auto positions = sibling_positions(indices, value.size());
    require(positions.size() == value.nodes().size(), "Invalid hybrid Merkle sibling count");
    for (size_t position : positions)
        require(value.nodes().contains(position), "Invalid hybrid Merkle sibling position");
}

template <ff::FiniteField Field>
Field field(std::span<const uint32_t> limbs) {
    require(limbs.size() == 8, "Invalid hybrid field size");
    Field result;
    result.import_limbs(limbs);
    const auto canonical = result.export_limbs();
    require(std::ranges::equal(limbs, canonical), "Noncanonical hybrid field element");
    return result;
}

template <ff::FiniteField Field>
std::vector<Field> fields(const std::vector<uint32_t>& limbs, size_t expected) {
    require(limbs.size() == expected * 8, "Invalid hybrid field row size");
    std::vector<Field> result;
    result.reserve(expected);
    for (size_t i = 0; i < expected; ++i)
        result.push_back(field<Field>(std::span(limbs).subspan(i * 8, 8)));
    return result;
}

inline preprocessing::sampled_row_tag row_tag(uint32_t kind, bool stage2) {
    using enum preprocessing::sampled_row_tag;
    return stage2 ? (kind == 1 ? stage2_linear_randomness : stage2_quadratic_randomness)
                  : (kind == 1 ? stage1_linear_witness : stage1_quadratic_witness);
}

} // namespace validation

// Checks the Ligetron component only. The caller must additionally verify the
// Groth16 proof using these exact transcript-derived r,s and the checked p.v.
template <ff::FiniteField Field>
bool verify_rows(ntt::reed_solomon<Field>& encoder, const relation& rel,
                 const challenges<Field>& challenge,
                 const std::vector<uint32_t>& indices, const proof& p) {
    try {
        using validation::require;
        validation::relation_shape(rel);
        validation::sampling(indices, rel);
        require(p.relation_id == rel.id, "Hybrid proof belongs to another relation");
        require(encoder.message_size() == rel.packing_size &&
                    encoder.codeword_size() == rel.codeword_size,
                "Hybrid encoder parameters differ from setup");
        validation::opening(p.stage1_decommit, rel, indices);
        validation::opening(p.stage2_decommit, rel, indices);
        require(p.sampled_stage1_rows.size() == rel.layout.size() &&
                    p.sampled_stage2_rows.size() == rel.layout.size(),
                "Hybrid proof has the wrong witness schedule length");

        const size_t samples = indices.size(), n = rel.codeword_size;
        const size_t logical = rel.packing_size - rel.sample_size;
        auto code1 = validation::fields<Field>(p.code1, n);
        auto code2 = validation::fields<Field>(p.code2, n);
        auto linear = validation::fields<Field>(p.linear, n);
        auto quadratic = validation::fields<Field>(p.quadratic, n);
        auto fingerprint = validation::fields<Field>(p.fingerprint, n);
        const Field instance = validation::field<Field>(p.instance_sum);
        const Field v = validation::field<Field>(p.v);

        // Decode is valid only after checking the product-degree bound. The
        // decoder otherwise drops high coefficients and can hide a residual.
        require(encoder.is_codeword(code1) && encoder.is_codeword(code2),
                "Hybrid code-test degree check failed");
        const size_t product_bound = 2 * size_t(rel.packing_size) - 1;
        require(encoder.is_codeword(linear, product_bound) &&
                    encoder.is_codeword(quadratic, product_bound) &&
                    encoder.is_codeword(fingerprint, product_bound),
                "Hybrid product-test degree check failed");

        std::vector<Field> powers(n);
        Field power = challenge.s;
        for (size_t j = 0; j < logical; ++j) {
            powers[j] = power;
            power *= challenge.s;
        }
        encoder.inplace_encode(powers);
        Field stride;
        Field::powm_ui(stride, challenge.s, static_cast<uint32_t>(logical));
        Field row_scale{1u};
        ff::power_sequence<Field> code1_weights(challenge.code1, 1u);
        ff::power_sequence<Field> code2_weights(challenge.code2, 1u);
        ff::power_sequence<Field> quadratic_weights(challenge.quadratic, 1u);
        std::vector<Field> code1_acc(samples), code2_acc(samples), linear_acc(samples),
            quadratic_acc(samples), fingerprint_acc(samples);
        std::vector<vm::zkp::sha256> hash1(samples), hash2(samples);

        for (size_t event = 0; event < rel.layout.size(); ++event) {
            const uint32_t kind = rel.layout[event];
            const auto& first = p.sampled_stage1_rows[event];
            const auto& second = p.sampled_stage2_rows[event];
            require(first.tag == validation::row_tag(kind, false) &&
                        second.tag == validation::row_tag(kind, true),
                    "Hybrid sampled row does not match trusted layout");
            const auto values = validation::fields<Field>(first.flattened_limbs, kind * samples);
            const auto randoms = validation::fields<Field>(second.flattened_limbs, kind * samples);

            for (uint32_t row = 0; row < kind; ++row) {
                const Field c1 = code1_weights.next(), c2 = code2_weights.next();
                for (size_t sample = 0; sample < samples; ++sample) {
                    const size_t offset = row * samples + sample;
                    const auto& w = values[offset];
                    const auto& b = randoms[offset];
                    code1_acc[sample] += c1 * w;
                    code2_acc[sample] += c2 * b;
                    linear_acc[sample] += w * b;
                    fingerprint_acc[sample] += row_scale * powers[indices[sample]] * b;
                    hash1[sample] << w.export_limbs();
                    hash2[sample] << b.export_limbs();
                }
                row_scale *= stride;
            }
            if (kind == 3) {
                const Field weight = quadratic_weights.next();
                for (size_t sample = 0; sample < samples; ++sample)
                    quadratic_acc[sample] += weight *
                        (values[sample] * values[samples + sample] - values[2 * samples + sample]);
            }
        }

        std::vector<digest> leaves1, leaves2;
        leaves1.reserve(samples);
        leaves2.reserve(samples);
        for (size_t sample = 0; sample < samples; ++sample) {
            leaves1.push_back(hash1[sample].flush_digest());
            leaves2.push_back(hash2[sample].flush_digest());
            const size_t index = indices[sample];
            require(code1[index] == code1_acc[sample] && code2[index] == code2_acc[sample] &&
                        linear[index] == linear_acc[sample] &&
                        quadratic[index] == quadratic_acc[sample] &&
                        fingerprint[index] == fingerprint_acc[sample],
                    "Hybrid sampled test equality failed");
        }
        using tree = vm::zkp::merkle_tree<vm::zkp::sha256>;
        require(tree::recommit(leaves1, p.stage1_decommit) == p.stage1_root &&
                    tree::recommit(leaves2, p.stage2_decommit) == p.stage2_root,
                "Hybrid Merkle commitment check failed");

        encoder.inplace_decode(linear);
        encoder.inplace_decode(quadratic);
        encoder.inplace_decode(fingerprint);
        Field linear_sum = instance, fingerprint_sum = instance;
        for (size_t lane = 0; lane < logical; ++lane) {
            linear_sum += linear[lane];
            fingerprint_sum += fingerprint[lane];
            require(quadratic[lane] == Field{}, "Hybrid witness multiplication check failed");
        }
        require(linear_sum == Field{}, "Hybrid linear test failed");
        require(fingerprint_sum == v, "Hybrid fingerprint does not match Groth16 output");
        return true;
    } catch (const std::exception& error) {
        LIGERO_LOG_DEBUG << "hybrid row verification failed: " << error.what();
        return false;
    }
}

} // namespace ligero::core::hybrid

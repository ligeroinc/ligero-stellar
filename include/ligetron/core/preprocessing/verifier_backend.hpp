/*
 * Copyright (C) 2023-2025 Ligero, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <ligetron/core/preprocessing/common.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/power_sequence.hpp>
#include <ligetron/ntt/reed_solomon.hpp>
#include <params.hpp>
#include <zkp/hash.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <ranges>
#include <span>
#include <utility>
#include <vector>

#include <util/log.hpp>
#include <zkp/merkle_tree.hpp>

namespace ligero::core::preprocessing {

template <ff::FiniteField Field>
struct verifier_backend {
    using field_type = Field;

    verifier_backend(ntt::reed_solomon<field_type>& encoder, field_type column_base,
                     field_type rho, std::vector<uint32_t> sampling_index, proof p)
        : encoder_(encoder), column_base_(std::move(column_base)), ps_linear_code_{rho, 1u},
          ps_quadratic_code_{rho, 1u},
          ps_quad_{rho, 1u}, ps_rs_{rho, 1u}, ps_lookup_{std::move(rho), 1u},
          sampling_index_(std::move(sampling_index)), proof_(std::move(p)) {
        stage0_hashers_.resize(sampling_index_.size());
        stage1_hashers_.resize(sampling_index_.size());
        stage2_hashers_.resize(sampling_index_.size());
        stage3_hashers_.resize(sampling_index_.size());
        stage4_hashers_.resize(sampling_index_.size());
    }

    bool verify() {
        const size_t plaintext_size = encoder_.message_size() - vm::params::sample_size;

        std::vector<field_type> code_acc(sampling_index_.size());
        std::vector<field_type> lin_acc(sampling_index_.size());
        std::vector<field_type> quad_acc(sampling_index_.size());
        std::vector<field_type> randomness_fingerprint_witness_term_acc(sampling_index_.size());
        std::vector<field_type> randomness_fingerprint_preprocessing_term_acc(
            sampling_index_.size());

        // Column 0 is reserved for affine instance terms, so physical witness
        // columns start with s^1, not s^0. Reuse this encoded row with a scale
        // that advances the global column offset for each witness row.
        std::vector<field_type> encoded_witness_column_powers(encoder_.codeword_size());
        field_type column_power = column_base_;
        for (size_t column : std::views::indices(plaintext_size)) {
            encoded_witness_column_powers[column] = column_power;
            column_power *= column_base_;
        }
        encoder_.inplace_encode(encoded_witness_column_powers);

        field_type witness_row_scale{1u};
        field_type witness_row_stride;
        field_type::powm_ui(witness_row_stride, column_base_,
                            static_cast<uint32_t>(plaintext_size));

        bool stage0_rows_valid = true;
        for (const auto& record : proof_.sampled_stage0_rows_) {
            if (!sampled_row_is_valid(record,
                                      sampled_row_tag::stage0_preprocessing_matrix)) {
                stage0_rows_valid = false;
                continue;
            }

            auto rows = view_as_sampled_row_tuple<5>(record);
            for (size_t i : std::views::indices(sampling_index_.size())) {
                const auto& [coefficient, exponent, exponent_count, column, column_count] = rows[i];
                stage0_hashers_[i] << coefficient.export_limbs() << exponent.export_limbs()
                                   << exponent_count.export_limbs() << column.export_limbs()
                                   << column_count.export_limbs();
            }
        }
        LIGERO_LOG_DEBUG << "stage0 row metadata valid: " << stage0_rows_valid;

        std::vector<vm::zkp::sha256::digest> stage0_final_digests;
        for (auto& hasher : stage0_hashers_) {
            stage0_final_digests.emplace_back(hasher.flush_digest());
        }

        const bool stage0_root_equal =
            vm::zkp::merkle_tree<vm::zkp::sha256>::recommit(
                stage0_final_digests, proof_.stage0_decommit) == proof_.stage0_root;
        LIGERO_LOG_DEBUG << "stage0 root equal: " << stage0_root_equal;

        bool witness_rows_valid =
            proof_.sampled_stage1_rows_.size() == proof_.sampled_stage2_rows_.size();
        const size_t witness_record_count =
            std::min(proof_.sampled_stage1_rows_.size(), proof_.sampled_stage2_rows_.size());
        for (size_t record_index : std::views::indices(witness_record_count)) {
            const auto& value_record = proof_.sampled_stage1_rows_[record_index];
            const auto& randomness_record = proof_.sampled_stage2_rows_[record_index];

            const bool is_linear =
                value_record.tag == sampled_row_tag::stage1_linear_witness &&
                randomness_record.tag == sampled_row_tag::stage2_linear_randomness;
            const bool is_quadratic =
                value_record.tag == sampled_row_tag::stage1_quadratic_witness &&
                randomness_record.tag == sampled_row_tag::stage2_quadratic_randomness;

            if (is_linear) {
                if (!sampled_row_is_valid(value_record,
                                          sampled_row_tag::stage1_linear_witness) ||
                    !sampled_row_is_valid(randomness_record,
                                          sampled_row_tag::stage2_linear_randomness)) {
                    witness_rows_valid = false;
                    continue;
                }

                auto value_rows = view_as_sampled_row(value_record);
                auto randomness_rows = view_as_sampled_row(randomness_record);
                auto values = *value_rows.begin();
                auto randomness = *randomness_rows.begin();
                const field_type code_challenge = ps_linear_code_.next();
                for (size_t i : std::views::indices(sampling_index_.size())) {
                    code_acc[i] += code_challenge * values[i];
                    lin_acc[i] += values[i] * randomness[i];
                    randomness_fingerprint_witness_term_acc[i] +=
                        witness_row_scale * encoded_witness_column_powers[sampling_index_[i]] *
                        randomness[i];
                    stage1_hashers_[i] << values[i].export_limbs();
                    stage2_hashers_[i] << randomness[i].export_limbs();
                }
                witness_row_scale *= witness_row_stride;
                continue;
            }

            if (is_quadratic) {
                if (!sampled_row_is_valid(value_record,
                                          sampled_row_tag::stage1_quadratic_witness) ||
                    !sampled_row_is_valid(randomness_record,
                                          sampled_row_tag::stage2_quadratic_randomness)) {
                    witness_rows_valid = false;
                    continue;
                }

                auto values = view_as_sampled_row_tuple<3>(value_record);
                auto randomness = view_as_sampled_row_tuple<3>(randomness_record);
                const field_type challenge = ps_quad_.next();
                const std::array code_challenges{
                    ps_quadratic_code_.next(),
                    ps_quadratic_code_.next(),
                    ps_quadratic_code_.next(),
                };
                std::array<field_type, 3> row_scales;
                for (auto& row_scale : row_scales) {
                    row_scale = witness_row_scale;
                    witness_row_scale *= witness_row_stride;
                }
                for (size_t i : std::views::indices(sampling_index_.size())) {
                    auto&& [v0, v1, v2] = values[i];
                    auto&& [r0, r1, r2] = randomness[i];

                    code_acc[i] += code_challenges[0] * v0 + code_challenges[1] * v1 +
                                   code_challenges[2] * v2;
                    lin_acc[i] += v0 * r0 + v1 * r1 + v2 * r2;
                    quad_acc[i] += challenge * (v0 * v1 - v2);
                    const field_type encoded_power =
                        encoded_witness_column_powers[sampling_index_[i]];
                    randomness_fingerprint_witness_term_acc[i] +=
                        encoded_power * (row_scales[0] * r0 + row_scales[1] * r1 +
                                         row_scales[2] * r2);

                    stage1_hashers_[i]
                        << v0.export_limbs() << v1.export_limbs() << v2.export_limbs();
                    stage2_hashers_[i]
                        << r0.export_limbs() << r1.export_limbs() << r2.export_limbs();
                }
                continue;
            }

            witness_rows_valid = false;
        }
        LIGERO_LOG_DEBUG << "witness row metadata valid: " << witness_rows_valid;

        std::vector<vm::zkp::sha256::digest> stage1_final_digests, stage2_final_digests;
        for (size_t i : std::views::indices(sampling_index_.size())) {
            stage1_final_digests.emplace_back(stage1_hashers_[i].flush_digest());
            stage2_final_digests.emplace_back(stage2_hashers_[i].flush_digest());
        }

        bool stage1_root_equal =
            vm::zkp::merkle_tree<vm::zkp::sha256>::recommit(
                stage1_final_digests, proof_.stage1_decommit) == proof_.stage1_root;
        LIGERO_LOG_DEBUG << "stage1 root equal: " << stage1_root_equal;

        bool stage2_root_equal =
            vm::zkp::merkle_tree<vm::zkp::sha256>::recommit(
                stage2_final_digests, proof_.stage2_decommit) == proof_.stage2_root;
        LIGERO_LOG_DEBUG << "stage2 root equal: " << stage2_root_equal;

        bool stage3_rows_valid = true;
        for (const auto& record : proof_.sampled_stage3_rows_) {
            if (!sampled_row_is_valid(record,
                                      sampled_row_tag::stage3_preprocessing_powers)) {
                stage3_rows_valid = false;
                continue;
            }

            auto rows = view_as_sampled_row_tuple<3>(record);
            const field_type challenge = ps_rs_.next();
            for (size_t i : std::views::indices(sampling_index_.size())) {
                const auto&& [r, s, rs] = rows[i];
                // Update stage3 quadratic checks
                quad_acc[i] += challenge * (r * s - rs);
                // LIGERO_LOG_DEBUG << "r:" << r << ", s: " << s << ", rs: " << out;

                stage3_hashers_[i] << r.export_limbs() << s.export_limbs() << rs.export_limbs();
            }
        }
        LIGERO_LOG_DEBUG << "stage3 row metadata valid: " << stage3_rows_valid;

        std::vector<vm::zkp::sha256::digest> stage3_final_digests;
        for (auto& hasher : stage3_hashers_) {
            stage3_final_digests.emplace_back(hasher.flush_digest());
        }

        bool stage3_root_equal =
            vm::zkp::merkle_tree<vm::zkp::sha256>::recommit(
                stage3_final_digests, proof_.stage3_decommit) == proof_.stage3_root;
        LIGERO_LOG_DEBUG << "stage3 root equal: " << stage3_root_equal;

        bool randomness_fingerprint_source_rows_valid =
            proof_.sampled_stage0_rows_.size() == proof_.sampled_stage3_rows_.size();
        const size_t preprocessing_record_count =
            std::min(proof_.sampled_stage0_rows_.size(), proof_.sampled_stage3_rows_.size());
        for (size_t record_index : std::views::indices(preprocessing_record_count)) {
            const auto& metadata_record = proof_.sampled_stage0_rows_[record_index];
            const auto& power_record = proof_.sampled_stage3_rows_[record_index];
            if (!sampled_row_is_valid(metadata_record,
                                      sampled_row_tag::stage0_preprocessing_matrix) ||
                !sampled_row_is_valid(power_record,
                                      sampled_row_tag::stage3_preprocessing_powers)) {
                randomness_fingerprint_source_rows_valid = false;
                continue;
            }

            auto metadata = view_as_sampled_row(metadata_record);
            auto powers = view_as_sampled_row(power_record);
            auto coefficients = metadata[0];
            auto products = powers[2];
            for (size_t i : std::views::indices(sampling_index_.size())) {
                randomness_fingerprint_preprocessing_term_acc[i] +=
                    coefficients[i] * products[i];
            }
        }
        LIGERO_LOG_DEBUG << "randomness fingerprint source rows valid: "
                         << randomness_fingerprint_source_rows_valid;

        std::vector<field_type> prev_lhs(sampling_index_.size(), field_type{1u});
        std::vector<field_type> prev_rhs(sampling_index_.size(), field_type{1u});
        bool stage4_rows_valid = true;

        // TODO: Bind the stage-4 factors to stage 0 and stage 3. For ordinary
        // preprocessing rows, factor rows 0-3 are linear combinations of the
        // matching stage-0 metadata and stage-3 power codewords, so their
        // sampled values can be reconstructed from sampled openings. Balancing
        // factors depend on global terminal counts. Sampled stage-0 openings
        // do not provide those counts; verification needs auxiliary full
        // stage-0 rows or an equivalent authenticated count summary.
        for (const auto& record : proof_.sampled_stage4_rows_) {
            if (!sampled_row_is_valid(record, sampled_row_tag::stage4_lookup)) {
                stage4_rows_valid = false;
                continue;
            }

            auto rows = view_as_sampled_row_tuple<8>(record);
            const field_type challenge = ps_lookup_.next();
            for (size_t i : std::views::indices(sampling_index_.size())) {
                // for (auto&& [out, prevl, prevr, pack] : std::views::zip(quad_acc, prev_lhs,
                // prev_rhs, rows)) {
                const auto& [r0, r1, r2, r3, r0r2, r1r3, lacc, racc] = rows[i];

                stage4_hashers_[i] << r0.export_limbs() << r1.export_limbs() << r2.export_limbs()
                                   << r3.export_limbs() << r0r2.export_limbs()
                                   << r1r3.export_limbs() << lacc.export_limbs()
                                   << racc.export_limbs();

                // Update stage4 lookup rows
                quad_acc[i] += challenge * (r0 * r2 - r0r2);
                quad_acc[i] += challenge * (r1 * r3 - r1r3);

                quad_acc[i] += challenge * (prev_lhs[i] * r0r2 - lacc);
                quad_acc[i] += challenge * (prev_rhs[i] * r1r3 - racc);

                prev_lhs[i] = std::move(lacc);
                prev_rhs[i] = std::move(racc);
            }
        }
        LIGERO_LOG_DEBUG << "stage4 row metadata valid: " << stage4_rows_valid;

        auto encoded_lhs_accumulator = std::ranges::to<std::vector<field_type>>(
            view_as_field(proof_.host_encoded_lookup_lhs_accumulator_));
        auto encoded_rhs_accumulator = std::ranges::to<std::vector<field_type>>(
            view_as_field(proof_.host_encoded_lookup_rhs_accumulator_));
        const bool accumulator_row_sizes_valid =
            encoded_lhs_accumulator.size() == encoder_.codeword_size() &&
            encoded_rhs_accumulator.size() == encoder_.codeword_size();

        bool accumulator_openings_match = accumulator_row_sizes_valid;
        for (size_t i : std::views::indices(sampling_index_.size())) {
            const bool proof_rows_match =
                accumulator_row_sizes_valid &&
                prev_lhs[i] == encoded_lhs_accumulator[sampling_index_[i]] &&
                prev_rhs[i] == encoded_rhs_accumulator[sampling_index_[i]];
            if (accumulator_openings_match && !proof_rows_match) {
                LIGERO_LOG_DEBUG << "lookup accumulator mismatch at codeword column "
                                 << sampling_index_[i];
            }
            accumulator_openings_match &= proof_rows_match;
        }
        LIGERO_LOG_DEBUG << "lookup accumulator openings match: " << accumulator_openings_match;

        std::vector<vm::zkp::sha256::digest> stage4_final_digests;
        for (auto& hasher : stage4_hashers_) {
            stage4_final_digests.emplace_back(hasher.flush_digest());
        }

        bool stage4_root_equal =
            vm::zkp::merkle_tree<vm::zkp::sha256>::recommit(
                stage4_final_digests, proof_.stage4_decommit) == proof_.stage4_root;
        LIGERO_LOG_DEBUG << "stage4 root equal: " << stage4_root_equal;

        const bool accumulator_degrees_valid = accumulator_row_sizes_valid &&
                                               encoder_.is_codeword(encoded_lhs_accumulator) &&
                                               encoder_.is_codeword(encoded_rhs_accumulator);

        field_type lhs_accumulator_product{1u};
        field_type rhs_accumulator_product{1u};
        if (accumulator_row_sizes_valid) {
            encoder_.inplace_decode(encoded_lhs_accumulator);
            encoder_.inplace_decode(encoded_rhs_accumulator);
            lhs_accumulator_product =
                std::ranges::fold_left(encoded_lhs_accumulator | std::views::take(plaintext_size),
                                       field_type{1u}, std::multiplies{});
            rhs_accumulator_product =
                std::ranges::fold_left(encoded_rhs_accumulator | std::views::take(plaintext_size),
                                       field_type{1u}, std::multiplies{});
        }
        const bool accumulator_products_equal =
            accumulator_row_sizes_valid && lhs_accumulator_product == rhs_accumulator_product;
        LIGERO_LOG_DEBUG << "lookup accumulator degree valid: " << accumulator_degrees_valid;
        LIGERO_LOG_DEBUG << "lookup accumulator lhs product: " << lhs_accumulator_product;
        LIGERO_LOG_DEBUG << "lookup accumulator rhs product: " << rhs_accumulator_product;
        LIGERO_LOG_DEBUG << "lookup accumulator products equal: " << accumulator_products_equal;

        auto reconstructed_code_test =
            std::ranges::to<std::vector<field_type>>(view_as_field(proof_.host_encoded_code_test_));
        auto sampled_host_code_view =
            sampling_index_ | std::views::transform([&](uint32_t i) -> decltype(auto) {
                return reconstructed_code_test[i];
            });
        auto reconstructed_linear_test = std::ranges::to<std::vector<field_type>>(
            view_as_field(proof_.host_encoded_linear_test_));
        auto sampled_host_linear_view =
            sampling_index_ | std::views::transform([&](uint32_t i) -> decltype(auto) {
                return reconstructed_linear_test[i];
            });
        auto reconstructed_quad_test = std::ranges::to<std::vector<field_type>>(
            view_as_field(proof_.host_encoded_quadratic_test_));
        auto sampled_host_quadratic_view =
            sampling_index_ | std::views::transform([&](uint32_t i) -> decltype(auto) {
                return reconstructed_quad_test[i];
            });

        bool code_column_match =
            std::ranges::equal(sampled_host_code_view, code_acc, std::equal_to{});
        bool lin_column_match =
            std::ranges::equal(sampled_host_linear_view, lin_acc, std::equal_to{});
        bool quad_column_match =
            std::ranges::equal(sampled_host_quadratic_view, quad_acc, std::equal_to{});

        const bool code_degree_valid = encoder_.is_codeword(reconstructed_code_test);

        LIGERO_LOG_DEBUG << "code col match:" << code_column_match;
        LIGERO_LOG_DEBUG << "code degree valid:" << code_degree_valid;
        LIGERO_LOG_DEBUG << "linear col match:" << lin_column_match;
        LIGERO_LOG_DEBUG << "quadratic col match:" << quad_column_match;

        // for (size_t i : std::views::indices(sampling_index_.size())) {
        //     LIGERO_LOG_DEBUG << i << ": " << sampled_host_quadratic_view[i] << " <> " <<
        //     quad_acc[i];
        // }

        // Decode host linear test result and check sum to 0
        // --------------------------------------------------
        encoder_.inplace_decode(reconstructed_linear_test);
        encoder_.inplace_decode(reconstructed_quad_test);

        field_type sum;
        sum.import_limbs(proof_.instance_sum);
        sum = std::ranges::fold_left(reconstructed_linear_test | std::views::take(plaintext_size),
                                     sum, std::plus{});
        bool lin_sum_is_zero = sum == 0;
        LIGERO_LOG_DEBUG << "sum: " << sum;

        bool quad_low_all_zero =
            std::ranges::all_of(reconstructed_quad_test | std::views::take(plaintext_size),
                                [](const auto& v) { return v == 0; });
        LIGERO_LOG_DEBUG << "quad check: " << quad_low_all_zero;

        constexpr size_t field_u32_size = field_type::num_bytes / sizeof(uint32_t);
        const size_t encoded_row_u32_size = encoder_.codeword_size() * field_u32_size;
        const bool randomness_fingerprint_terms_valid =
            proof_.host_encoded_randomness_fingerprint_witness_term_.size() ==
                encoded_row_u32_size &&
            proof_.host_encoded_randomness_fingerprint_preprocessing_term_.size() ==
                encoded_row_u32_size;
        std::vector<field_type> encoded_randomness_fingerprint_witness_term;
        std::vector<field_type> encoded_randomness_fingerprint_preprocessing_term;
        if (randomness_fingerprint_terms_valid) {
            encoded_randomness_fingerprint_witness_term =
                std::ranges::to<std::vector<field_type>>(view_as_field(
                    proof_.host_encoded_randomness_fingerprint_witness_term_));
            encoded_randomness_fingerprint_preprocessing_term =
                std::ranges::to<std::vector<field_type>>(view_as_field(
                    proof_.host_encoded_randomness_fingerprint_preprocessing_term_));
        } else {
            encoded_randomness_fingerprint_witness_term.resize(encoder_.codeword_size());
            encoded_randomness_fingerprint_preprocessing_term.resize(encoder_.codeword_size());
        }

        bool randomness_fingerprint_openings_match = randomness_fingerprint_terms_valid &&
                                                     witness_rows_valid &&
                                                     randomness_fingerprint_source_rows_valid;
        for (size_t i : std::views::indices(sampling_index_.size())) {
            randomness_fingerprint_openings_match &=
                encoded_randomness_fingerprint_witness_term[sampling_index_[i]] ==
                    randomness_fingerprint_witness_term_acc[i] &&
                encoded_randomness_fingerprint_preprocessing_term[sampling_index_[i]] ==
                    randomness_fingerprint_preprocessing_term_acc[i];
        }

        const size_t randomness_fingerprint_degree_bound = 2 * encoder_.message_size() - 1;
        const bool randomness_fingerprint_degrees_valid =
            randomness_fingerprint_terms_valid &&
            encoder_.is_codeword(encoded_randomness_fingerprint_witness_term,
                                 randomness_fingerprint_degree_bound) &&
            encoder_.is_codeword(encoded_randomness_fingerprint_preprocessing_term,
                                 randomness_fingerprint_degree_bound);

        encoder_.inplace_decode(encoded_randomness_fingerprint_witness_term);
        encoder_.inplace_decode(encoded_randomness_fingerprint_preprocessing_term);
        const field_type randomness_fingerprint_witness_term_sum = std::ranges::fold_left(
            encoded_randomness_fingerprint_witness_term | std::views::take(plaintext_size),
            field_type{}, std::plus{});
        const field_type randomness_fingerprint_preprocessing_term_sum =
            std::ranges::fold_left(encoded_randomness_fingerprint_preprocessing_term |
                                       std::views::take(plaintext_size),
                                   field_type{}, std::plus{});
        field_type instance_sum;
        instance_sum.import_limbs(proof_.instance_sum);
        const bool randomness_fingerprint_identity_holds =
            randomness_fingerprint_terms_valid && randomness_fingerprint_degrees_valid &&
            instance_sum + randomness_fingerprint_witness_term_sum ==
                randomness_fingerprint_preprocessing_term_sum;

        LIGERO_LOG_DEBUG << "randomness fingerprint openings match: "
                         << randomness_fingerprint_openings_match;
        LIGERO_LOG_DEBUG << "randomness fingerprint degrees valid: "
                         << randomness_fingerprint_degrees_valid;
        LIGERO_LOG_DEBUG << "randomness fingerprint witness term sum: "
                         << randomness_fingerprint_witness_term_sum;
        LIGERO_LOG_DEBUG << "randomness fingerprint preprocessing term sum: "
                         << randomness_fingerprint_preprocessing_term_sum;
        LIGERO_LOG_DEBUG << "randomness fingerprint identity holds: "
                         << randomness_fingerprint_identity_holds;

        return stage0_rows_valid && witness_rows_valid && stage3_rows_valid && stage4_rows_valid &&
               stage0_root_equal && stage1_root_equal && stage2_root_equal && stage3_root_equal &&
               stage4_root_equal && accumulator_openings_match && accumulator_degrees_valid &&
               accumulator_products_equal && code_column_match && code_degree_valid &&
               lin_column_match && lin_sum_is_zero && quad_column_match && quad_low_all_zero &&
               randomness_fingerprint_source_rows_valid &&
               randomness_fingerprint_openings_match &&
               randomness_fingerprint_degrees_valid && randomness_fingerprint_identity_holds;
    }

private:
    auto view_as_field(std::ranges::random_access_range auto&& range) {
        static constexpr size_t field_u32_size = field_type::num_bytes / sizeof(uint32_t);
        auto limbs = std::views::all(std::forward<decltype(range)>(range));
        const size_t limb_count = std::ranges::distance(limbs);
        const size_t field_count =
            limb_count / field_u32_size + (limb_count % field_u32_size != 0u);
        return std::views::iota(size_t{0}, field_count) |
               std::views::transform([limbs = std::move(limbs), limb_count](size_t index) {
                   const size_t offset = index * field_u32_size;
                   const auto first = std::ranges::begin(limbs) + offset;
                   const auto last = first + std::min(field_u32_size, limb_count - offset);
                   field_type f;
                   f.import_limbs(first, last);
                   return f;
               });
    }

    bool sampled_row_is_valid(const sampled_row& row, sampled_row_tag expected_tag) const {
        constexpr size_t field_u32_size = field_type::num_bytes / sizeof(uint32_t);
        const size_t expected_u32_size =
            sampled_row_field_count(expected_tag) * sampling_index_.size() * field_u32_size;
        return row.tag == expected_tag && row.flattened_limbs.size() == expected_u32_size;
    }

    auto view_as_sampled_row(const sampled_row& row) {
        auto fields = view_as_field(row.flattened_limbs);
        const size_t row_size = sampling_index_.size();
        const size_t field_count = fields.size();
        const size_t row_count = field_count / row_size + (field_count % row_size != 0u);
        return std::views::iota(size_t{0}, row_count) |
               std::views::transform([fields = std::move(fields), row_size, field_count](size_t row) {
                   const size_t offset = row * row_size;
                   // Rows must keep their field view after the outer view is destroyed.
                   auto row_fields = fields;
                   return std::move(row_fields) | std::views::drop(offset) |
                          std::views::take(std::min(row_size, field_count - offset));
               });
    }

    template <size_t N>
    auto view_as_sampled_row_tuple(const sampled_row& row) {
        auto rows = view_as_sampled_row(row);
        return [rows = std::move(rows)]<size_t... I>([[maybe_unused]] std::index_sequence<I...>) {
            return std::views::zip(rows[I]...);
        }(std::make_index_sequence<N>{});
    }

private:
    ntt::reed_solomon<field_type>& encoder_;
    field_type column_base_;

    std::vector<vm::zkp::sha256> stage0_hashers_, stage1_hashers_, stage2_hashers_;
    std::vector<vm::zkp::sha256> stage3_hashers_, stage4_hashers_;

    ff::power_sequence<field_type> ps_linear_code_, ps_quadratic_code_;
    ff::power_sequence<field_type> ps_quad_, ps_rs_, ps_lookup_;
    std::vector<uint32_t> sampling_index_;

    proof proof_;
};

} // namespace ligero::core::preprocessing

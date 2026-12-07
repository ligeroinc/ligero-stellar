/*
 * Copyright (C) 2023-2026 Ligero, Inc.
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

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <ranges>
#include <span>
#include <utility>
#include <vector>

#include <ligetron/core/preprocessing/backend_base.hpp>
#include <ligetron/core/preprocessing/common.hpp>
#include <ligetron/core/preprocessing/detail/matrix_export.hpp>
#include <ligetron/core/preprocessing/detail/stage_pipeline.hpp>
#include <ligetron/core/preprocessing/monomial.hpp>
#include <ligetron/core/preprocessing/preprocessing_matrix_stream.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/util/resource_ptr.hpp>

#include <util/log.hpp>
#include <wgpu.hpp>
#include <zkp/hash.hpp>

namespace ligero::core::preprocessing {

/**
 * Uniform wire backend for all seven preprocessing passes.
 *
 * The wire layer always carries the complete monomial type. Stage traits only
 * decide which fields are populated and which row processors consume them.
 * This keeps wire semantics identical across passes while avoiding work that a
 * particular pass does not need.
 */
template <ff::FiniteField Field, backend_stage Stage, typename Hasher = vm::zkp::sha256>
class backend : public backend_base<Field, monomial<Field>, monomial<Field>,
                                    stage_traits<Stage>::pad_encoding> {
public:
    using field_type = Field;
    using digest_type = typename Hasher::digest;
    using base_type =
        backend_base<Field, monomial<Field>, monomial<Field>, stage_traits<Stage>::pad_encoding>;
    using randomness_type = monomial<field_type>;
    using randomness_pool_type = typename base_type::randomness_pool_type;
    using preprocessing_matrix_entry_ptr = typename randomness_pool_type::ptr;

    using typename base_type::instance_type;
    using typename base_type::linear_witness_matrix_row;
    using typename base_type::quadratic_type;
    using typename base_type::quadratic_witness_matrix_rows;
    using typename base_type::value_type;
    using typename base_type::witness_ptr;
    using typename base_type::witness_type;

    static constexpr size_t default_pool_size = 512;

    backend(webgpu_context& executor, std::vector<digest_type>& sink)
        requires(Stage == backend_stage::stage0)
        : executor_(executor), randomness_pool_(default_pool_size),
          preprocessing_matrix_(executor.message_size()) {
        pipeline_.initialize_stage0(executor, sink);
        if (const char* path = std::getenv("LIGETRON_MATRIX_EXPORT"); path && *path) {
            matrix_export_ = std::make_unique<detail::matrix_export<field_type>>(path);
        }
    }

    template <typename EncodingRandomSeed>
    backend(webgpu_context& executor, EncodingRandomSeed seed, std::vector<digest_type>& sink)
        requires(Stage == backend_stage::stage1)
        : base_type(std::move(seed)), executor_(executor),
          randomness_pool_(default_pool_size),
          preprocessing_matrix_(executor.message_size()) {
        pipeline_.initialize_stage1(executor, sink);
    }

    backend(webgpu_context& executor, field_type r, std::vector<digest_type>& sink,
            proof& proof_sink)
        requires(Stage == backend_stage::stage2)
        : executor_(executor), evaluation_base_(std::move(r)),
          randomness_pool_(default_pool_size),
          preprocessing_matrix_(executor.message_size()) {
        pipeline_.initialize_stage2(executor, evaluation_base_, sink, proof_sink);
    }

    backend(webgpu_context& executor, field_type r, field_type s, std::vector<digest_type>& sink)
        requires(Stage == backend_stage::stage3)
        : executor_(executor), randomness_pool_(default_pool_size),
          preprocessing_matrix_(executor.message_size()) {
        pipeline_.initialize_stage3(executor, r, s, sink);
    }

    backend(webgpu_context& executor, lookup_randomness<field_type> randomness,
            std::vector<digest_type>& sink, proof& proof_sink)
        requires(Stage == backend_stage::stage4)
        : executor_(executor), randomness_pool_(default_pool_size),
          preprocessing_matrix_(executor.message_size()) {
        pipeline_.initialize_stage4(executor, std::move(randomness), sink, proof_sink);
    }

    template <typename EncodingRandomSeed>
    backend(webgpu_context& executor, EncodingRandomSeed seed,
            lookup_randomness<field_type> randomness, field_type rho, proof& sink)
        requires(Stage == backend_stage::stage5)
        : base_type(std::move(seed)), executor_(executor), randomness_pool_(default_pool_size),
          preprocessing_matrix_(executor.message_size()) {
        pipeline_.initialize_stage5(executor, randomness, std::move(rho), sink);
    }

    template <typename EncodingRandomSeed>
    backend(webgpu_context& executor, EncodingRandomSeed seed,
            lookup_randomness<field_type> randomness, field_type rho,
            std::vector<uint32_t> sampling_indices, proof& sink)
        requires(Stage == backend_stage::stage6)
        : base_type(std::move(seed)), executor_(executor), randomness_pool_(default_pool_size),
          preprocessing_matrix_(executor.message_size()) {
        pipeline_.initialize_stage6(executor, randomness, std::move(rho), sampling_indices, sink);
    }

    size_t message_size() const noexcept override { return executor_.message_size(); }

    size_t padded_message_size() const noexcept override { return executor_.padding_size(); }

    size_t codeword_size() const noexcept override { return executor_.encoding_size(); }

    preprocessing_matrix_entry_ptr derive_linear_randomness() override {
        auto randomness = randomness_pool_.acquire_resource();
        if constexpr (stage_traits<Stage>::needs_randomness) {
            randomness->exp = randomness_index_++;
            if constexpr (stage_traits<Stage>::needs_coefficients) {
                randomness->coeff.set_one();
            }
            if constexpr (stage_traits<Stage>::tracks_exponent_counts) {
                // Exponents are issued consecutively, so the vector index is
                // the exponent and no explicit key needs to be stored.
                assert(randomness->exp == exponent_counts_.size());
                exponent_counts_.push_back(1u);
            }
        }
        return randomness;
    }

    preprocessing_matrix_entry_ptr scale_randomness(const randomness_type& randomness,
                                                    const value_type& value) override {
        auto scaled = randomness_pool_.acquire_resource();
        if constexpr (stage_traits<Stage>::needs_randomness) {
            scaled->exp = randomness.exp;
            if constexpr (stage_traits<Stage>::needs_coefficients) {
                field_type::mul(scaled->coeff, randomness.coeff, value);
            }
        }
        return scaled;
    }

    void apply_randomness(const instance_type& instance, const randomness_type& randomness,
                          util::sign sign) override {
        if constexpr (!stage_traits<Stage>::needs_randomness) {
            return;
        }

        auto entry = make_entry(randomness);
        if constexpr (stage_traits<Stage>::needs_coefficients) {
            field_type::mul(entry->coeff, instance.val(), randomness.coeff);
            if (sign.is_negative()) {
                field_type::neg(entry->coeff, entry->coeff);
            }
        }

        if constexpr (stage_traits<Stage>::accumulates_instance_sum) {
            field_type power;
            field_type::powm_ui(power, evaluation_base_, entry->exp);
            instance_sum_ += power * entry->coeff;
        }

        if constexpr (stage_traits<Stage>::needs_matrix) {
            preprocessing_matrix_.push_back(std::move(entry));
        }
    }

    void apply_randomness(witness_type& witness, const randomness_type& randomness,
                          util::sign sign) override {
        if constexpr (!stage_traits<Stage>::needs_randomness) {
            return;
        }

        auto entry = make_entry(randomness);
        if constexpr (stage_traits<Stage>::needs_coefficients) {
            if (sign.is_positive()) {
                entry->coeff = randomness.coeff;
            } else {
                field_type::neg(entry->coeff, randomness.coeff);
            }
        }
        witness.rand().push_back(std::move(entry));
    }

    void process_linear_witness_matrix_row(linear_witness_matrix_row& row) override {
        pipeline_.on_linear_witness_matrix_row(row);

        if constexpr (stage_traits<Stage>::needs_matrix) {
            const size_t logical_width = this->message_size();
            assert(row.size() >= logical_width);
            for (const size_t column : std::views::indices(logical_width)) {
                preprocessing_matrix_.push_back(std::move(row[column]));
            }
            drain_preprocessing_matrix();
        }
    }

    void process_quadratic_witness_matrix_rows(quadratic_witness_matrix_rows& rows) override {
        pipeline_.on_quadratic_witness_matrix_rows(rows);

        if constexpr (stage_traits<Stage>::needs_matrix) {
            const size_t logical_width = this->message_size();
            assert(rows.size() >= logical_width);
            for (size_t row = 0; row < 3; ++row) {
                for (const size_t column : std::views::indices(logical_width)) {
                    preprocessing_matrix_.push_back(std::move(rows[column][row]));
                }
            }
            drain_preprocessing_matrix();
        }
    }

    void process_code_mask(std::span<const witness_ptr>) override {}
    void process_linear_mask(std::span<const witness_ptr>) override {}
    void process_quadratic_mask(std::span<const witness_ptr>) override {}

    void shutdown() override {
        if constexpr (stage_traits<Stage>::needs_matrix) {
            while (auto row = preprocessing_matrix_.flush_row()) {
                process_preprocessing_matrix_row(*row);
            }
        }

        pipeline_.finish(exponent_counts_, preprocessing_matrix_.column_counts(), instance_sum_);

        LIGERO_LOG_DEBUG << std::format("linear count: {}", this->linear_count_);
        LIGERO_LOG_DEBUG << std::format("quadratic count: {}", this->quadratic_count_);
        if constexpr (Stage == backend_stage::stage0) {
            if (matrix_export_) {
                matrix_export_->finish(randomness_index_ - 1u,
                                       preprocessing_matrix_.column_counts().size(),
                                       preprocessing_matrix_.entry_count());
            }
            // Columns include affine column zero and logical witness padding,
            // but exclude Reed-Solomon encoding-mask lanes.
            LIGERO_LOG_DEBUG << std::format(
                "preprocessing matrix dimensions: {} rows x {} columns (including affine column 0)",
                randomness_index_ - 1u, preprocessing_matrix_.column_counts().size());
            LIGERO_LOG_DEBUG << std::format("preprocessing matrix entries: {}",
                                            preprocessing_matrix_.entry_count());
        }
    }

private:
    preprocessing_matrix_entry_ptr make_entry(const randomness_type& randomness) {
        auto entry = randomness_pool_.acquire_resource();
        entry->exp = randomness.exp;
        if constexpr (stage_traits<Stage>::tracks_exponent_counts) {
            assert(randomness.exp > 0u && randomness.exp < exponent_counts_.size());
            entry->exp_count = exponent_counts_[randomness.exp]++;
        }
        return entry;
    }

    void drain_preprocessing_matrix() {
        while (auto row = preprocessing_matrix_.pop_row()) {
            process_preprocessing_matrix_row(*row);
        }
    }

    template <typename MatrixRow>
    void process_preprocessing_matrix_row(const MatrixRow& row) {
        if constexpr (Stage == backend_stage::stage0) {
            if (matrix_export_) {
                matrix_export_->append(row);
            }
        }
        pipeline_.on_preprocessing_matrix_row(row);
    }

private:
    webgpu_context& executor_;
    field_type evaluation_base_{};
    // Stage 2 binds the affine (column-zero) contribution before deriving s.
    field_type instance_sum_{};

    uint32_t randomness_index_ = 1u;
    std::vector<uint32_t> exponent_counts_{0u};
    randomness_pool_type randomness_pool_;
    preprocessing_matrix_stream<preprocessing_matrix_entry_ptr> preprocessing_matrix_;
    detail::stage_pipeline<field_type, Stage, Hasher> pipeline_;
    std::unique_ptr<detail::matrix_export<field_type>> matrix_export_;
};

} // namespace ligero::core::preprocessing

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

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include <ligetron/core/preprocessing/common.hpp>
#include <ligetron/core/preprocessing/detail/commitment.hpp>
#include <ligetron/core/preprocessing/detail/constraint_tests.hpp>
#include <ligetron/core/preprocessing/detail/fingerprint.hpp>
#include <ligetron/core/preprocessing/detail/row_buffers.hpp>
#include <ligetron/core/preprocessing/detail/sampler.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/webgpu/buffer_view.hpp>

#include <wgpu.hpp>
#include <zkp/hash.hpp>

namespace ligero::core::preprocessing {

enum class backend_stage : uint8_t {
    stage0,
    stage1,
    stage2,
    stage3,
    stage4,
    stage5,
    stage6,
};

template <backend_stage Stage>
struct stage_traits {
    static constexpr bool pad_encoding = Stage == backend_stage::stage1 ||
                                         Stage == backend_stage::stage5 ||
                                         Stage == backend_stage::stage6;
    static constexpr bool needs_randomness = Stage != backend_stage::stage1;
    static constexpr bool needs_coefficients =
        Stage == backend_stage::stage0 || Stage == backend_stage::stage2 ||
        Stage == backend_stage::stage5 || Stage == backend_stage::stage6;
    static constexpr bool tracks_exponent_counts =
        Stage == backend_stage::stage0 || Stage == backend_stage::stage4 ||
        Stage == backend_stage::stage5 || Stage == backend_stage::stage6;
    static constexpr bool accumulates_instance_sum = Stage == backend_stage::stage2;
    static constexpr bool needs_matrix =
        Stage == backend_stage::stage0 || Stage == backend_stage::stage3 ||
        Stage == backend_stage::stage4 || Stage == backend_stage::stage5 ||
        Stage == backend_stage::stage6;
    static constexpr bool needs_powmod =
        Stage == backend_stage::stage2 || Stage == backend_stage::stage3 ||
        Stage == backend_stage::stage4 || Stage == backend_stage::stage5 ||
        Stage == backend_stage::stage6;
};

namespace detail {

/** Collects witness and preprocessing matrix openings in the final pass. */
class stage6_sampling {
public:
    void initialize(webgpu_context& executor, const std::vector<uint32_t>& indices, proof& sink,
                    std::span<const webgpu::buffer_view> preprocessing_matrix,
                    std::span<const webgpu::buffer_view> values,
                    std::span<const webgpu::buffer_view> randomness,
                    std::span<const webgpu::buffer_view> powers,
                    std::span<const webgpu::buffer_view> lookups) {
        const size_t sample_count = indices.size();
        executor.sampling_init(indices);

        sink.sampled_stage0_rows_.clear();
        sink.sampled_stage1_rows_.clear();
        sink.sampled_stage2_rows_.clear();
        sink.sampled_stage3_rows_.clear();
        sink.sampled_stage4_rows_.clear();

        auto preprocessing_builder = sampler::builder(executor, sample_count);
        for (auto buffer : preprocessing_matrix) {
            preprocessing_builder.sample(buffer);
        }
        preprocessing_matrix_ =
            preprocessing_builder
                .sync_to(sink.sampled_stage0_rows_,
                         sampled_row_tag::stage0_preprocessing_matrix)
                .build();

        linear_ = sampler::builder(executor, sample_count)
                      .sample(values[0])
                      .sync_to(sink.sampled_stage1_rows_,
                               sampled_row_tag::stage1_linear_witness)
                      .sample(randomness[0])
                      .sync_to(sink.sampled_stage2_rows_,
                               sampled_row_tag::stage2_linear_randomness)
                      .build();

        quadratic_ = sampler::builder(executor, sample_count)
                         .sample(values[0])
                         .sample(values[1])
                         .sample(values[2])
                         .sync_to(sink.sampled_stage1_rows_,
                                  sampled_row_tag::stage1_quadratic_witness)
                         .sample(randomness[0])
                         .sample(randomness[1])
                         .sample(randomness[2])
                         .sync_to(sink.sampled_stage2_rows_,
                                  sampled_row_tag::stage2_quadratic_randomness)
                         .build();

        powers_ = sampler::builder(executor, sample_count)
                      .sample(powers[0])
                      .sample(powers[1])
                      .sample(powers[2])
                      .sync_to(sink.sampled_stage3_rows_,
                               sampled_row_tag::stage3_preprocessing_powers)
                      .build();

        auto lookup_builder = sampler::builder(executor, sample_count);
        for (auto buffer : lookups) {
            lookup_builder.sample(buffer);
        }
        lookups_ =
            lookup_builder.sync_to(sink.sampled_stage4_rows_, sampled_row_tag::stage4_lookup)
                .build();
    }

    void sample_linear() { linear_.run(); }
    void sample_quadratic() { quadratic_.run(); }

    void sample_preprocessing_matrix_row() {
        preprocessing_matrix_.run();
        powers_.run();
        lookups_.run();
    }

    void sample_final_lookup_row() { lookups_.run(); }

    void finish() {
        preprocessing_matrix_.shutdown();
        linear_.shutdown();
        quadratic_.shutdown();
        powers_.shutdown();
        lookups_.shutdown();
    }

private:
    sampler preprocessing_matrix_, linear_, quadratic_, powers_, lookups_;
};

/**
 * Stage-specific orchestration over reusable row processors.
 *
 * Every stage sees the same events. Compile-time stage traits decide which
 * transformations consume each event and whether their output is committed,
 * tested, or sampled.
 */
template <ff::FiniteField Field, backend_stage Stage, typename Hasher = vm::zkp::sha256>
class stage_pipeline {
public:
    using field_type = Field;
    using digest_type = typename Hasher::digest;

    void initialize_stage0(webgpu_context& executor, std::vector<digest_type>& sink)
        requires(Stage == backend_stage::stage0)
    {
        initialize_executor(executor, true);
        preprocessing_rows_.initialize(executor);
        preprocessing_commitment_.initialize(executor, preprocessing_rows_.encoded(), sink);
    }

    void initialize_stage1(webgpu_context& executor, std::vector<digest_type>& sink)
        requires(Stage == backend_stage::stage1)
    {
        initialize_executor(executor, true);
        witness_values_.initialize(executor);
        witness_commitment_.initialize(executor, witness_values_.linear(),
                                       witness_values_.quadratic(), sink);
    }

    void initialize_stage2(webgpu_context& executor, const field_type& r,
                           std::vector<digest_type>& sink, proof& proof_sink)
        requires(Stage == backend_stage::stage2)
    {
        initialize_executor(executor, true);
        witness_randomness_.initialize(executor, r);
        witness_commitment_.initialize(executor, witness_randomness_.linear(),
                                       witness_randomness_.quadratic(), sink);
        proof_sink_ = &proof_sink;
    }

    void initialize_stage3(webgpu_context& executor, const field_type& r, const field_type& s,
                           std::vector<digest_type>& sink)
        requires(Stage == backend_stage::stage3)
    {
        initialize_executor(executor, true);
        preprocessing_powers_.initialize(executor, r, s);
        preprocessing_commitment_.initialize(executor, preprocessing_powers_.encoded(), sink);
    }

    void initialize_stage4(webgpu_context& executor, lookup_randomness<field_type> randomness,
                           std::vector<digest_type>& sink, proof& proof_sink)
        requires(Stage == backend_stage::stage4)
    {
        initialize_executor(executor, true);
        preprocessing_lookups_.initialize(executor, std::move(randomness));
        lookup_commitment_.initialize(executor, preprocessing_lookups_.encoded(), sink);
        proof_sink_ = &proof_sink;
    }

    void initialize_stage5(webgpu_context& executor,
                           const lookup_randomness<field_type>& randomness, field_type rho,
                           proof& sink)
        requires(Stage == backend_stage::stage5)
    {
        initialize_composite(executor, randomness, std::move(rho));
        proof_sink_ = &sink;
    }

    void initialize_stage6(webgpu_context& executor,
                           const lookup_randomness<field_type>& randomness, field_type rho,
                           const std::vector<uint32_t>& sampling_indices, proof& sink)
        requires(Stage == backend_stage::stage6)
    {
        initialize_composite(executor, randomness, std::move(rho));
        sampling_.initialize(executor, sampling_indices, sink, preprocessing_rows_.encoded(),
                             witness_values_.quadratic(), witness_randomness_.quadratic(),
                             preprocessing_powers_.encoded(), preprocessing_lookups_.encoded());
        proof_sink_ = &sink;
    }

    template <typename WitnessRange>
    void on_linear_witness_matrix_row(const WitnessRange& witnesses) {
        if constexpr (Stage == backend_stage::stage1 || Stage == backend_stage::stage5 ||
                      Stage == backend_stage::stage6) {
            witness_values_.prepare_linear(witnesses);
        }
        if constexpr (Stage == backend_stage::stage2 || Stage == backend_stage::stage5 ||
                      Stage == backend_stage::stage6) {
            witness_randomness_.prepare_linear(witnesses);
        }

        if constexpr (Stage == backend_stage::stage1 || Stage == backend_stage::stage2) {
            witness_commitment_.commit_linear();
        }
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            tests_->test_linear_row();
        }
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            randomness_fingerprint_.accumulate_linear_witness_row();
        }
        if constexpr (Stage == backend_stage::stage6) {
            sampling_.sample_linear();
        }
    }

    template <typename RelationRange>
    void on_quadratic_witness_matrix_rows(const RelationRange& relations) {
        if constexpr (Stage == backend_stage::stage1 || Stage == backend_stage::stage5 ||
                      Stage == backend_stage::stage6) {
            witness_values_.prepare_quadratic(relations);
        }
        if constexpr (Stage == backend_stage::stage2 || Stage == backend_stage::stage5 ||
                      Stage == backend_stage::stage6) {
            witness_randomness_.prepare_quadratic(relations);
        }

        if constexpr (Stage == backend_stage::stage1 || Stage == backend_stage::stage2) {
            witness_commitment_.commit_quadratic();
        }
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            tests_->test_quadratic_row();
        }
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            randomness_fingerprint_.accumulate_quadratic_witness_rows();
        }
        if constexpr (Stage == backend_stage::stage6) {
            sampling_.sample_quadratic();
        }
    }

    template <typename MatrixRow>
    void on_preprocessing_matrix_row(const MatrixRow& row) {
        if constexpr (Stage == backend_stage::stage0) {
            preprocessing_rows_.prepare(row);
            preprocessing_commitment_.commit();
        }
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            preprocessing_rows_.prepare(row);
        }
        if constexpr (Stage == backend_stage::stage3 || Stage == backend_stage::stage5 ||
                      Stage == backend_stage::stage6) {
            preprocessing_powers_.prepare(row);
        }
        if constexpr (Stage == backend_stage::stage4 || Stage == backend_stage::stage5 ||
                      Stage == backend_stage::stage6) {
            preprocessing_lookups_.prepare(row);
        }
        if constexpr (Stage == backend_stage::stage3) {
            preprocessing_commitment_.commit();
        }
        if constexpr (Stage == backend_stage::stage4) {
            lookup_commitment_.commit();
        }
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            tests_->test_matrix_row(preprocessing_lookups_.encoded());
        }
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            randomness_fingerprint_.accumulate_preprocessing_matrix_row();
        }
        if constexpr (Stage == backend_stage::stage6) {
            sampling_.sample_preprocessing_matrix_row();
        }
    }

    template <typename ExponentCounts, typename ColumnCounts>
    void finish(const ExponentCounts& exponent_counts, const ColumnCounts& column_counts,
                const field_type& instance_sum) {
        if constexpr (Stage == backend_stage::stage0 || Stage == backend_stage::stage3) {
            preprocessing_commitment_.finish();
        }
        if constexpr (Stage == backend_stage::stage1 || Stage == backend_stage::stage2) {
            witness_commitment_.finish();
        }
        if constexpr (Stage == backend_stage::stage2) {
            proof_sink_->instance_sum = instance_sum.export_limbs();
        }
        if constexpr (Stage == backend_stage::stage4 || Stage == backend_stage::stage5 ||
                      Stage == backend_stage::stage6) {
            preprocessing_lookups_.prepare_balancing_lookup_rows(
                exponent_counts, column_counts, [this] {
                    if constexpr (Stage == backend_stage::stage4) {
                        lookup_commitment_.commit();
                    }
                    if constexpr (Stage == backend_stage::stage5 ||
                                  Stage == backend_stage::stage6) {
                        tests_->test_lookup_row(preprocessing_lookups_.encoded());
                    }
                    if constexpr (Stage == backend_stage::stage6) {
                        sampling_.sample_final_lookup_row();
                    }
                });

            if constexpr (Stage == backend_stage::stage4) {
                lookup_commitment_.finish();
                preprocessing_lookups_.copy_final_accumulator_rows(*proof_sink_);
                preprocessing_lookups_.log_final_accumulator_products();
            }
        }
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            if constexpr (Stage == backend_stage::stage6) {
                sampling_.finish();
            }
            randomness_fingerprint_.copy_to(*proof_sink_);
            tests_->copy_to(*proof_sink_);
        }
    }

private:
    void initialize_executor(webgpu_context& executor, bool hashes) {
        if constexpr (stage_traits<Stage>::needs_powmod) {
            executor.powmod_init(32);
        }
        if (hashes) {
            executor.sha256_init(executor.encoding_size());
        }
    }

    void initialize_composite(webgpu_context& executor, const lookup_randomness<field_type>& lookup,
                              field_type rho) {
        initialize_executor(executor, false);
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            preprocessing_rows_.initialize(executor);
        }
        witness_values_.initialize(executor);
        witness_randomness_.initialize(executor, lookup.r);
        preprocessing_powers_.initialize(executor, lookup.r, lookup.s);
        preprocessing_lookups_.initialize(executor, lookup);
        tests_.emplace(executor, std::move(rho), witness_values_.quadratic(),
                       witness_randomness_.quadratic(), preprocessing_powers_.encoded(),
                       preprocessing_lookups_.encoded());
        if constexpr (Stage == backend_stage::stage5 || Stage == backend_stage::stage6) {
            randomness_fingerprint_.initialize(executor, lookup.s,
                                               witness_randomness_.quadratic(),
                                               preprocessing_rows_.encoded(),
                                               preprocessing_powers_.encoded());
        }
    }

private:
    proof* proof_sink_ = nullptr;

    witness_value_matrix_rows<field_type> witness_values_;
    witness_randomness_matrix_rows<field_type> witness_randomness_;
    preprocessing_matrix_rows<field_type> preprocessing_rows_;
    preprocessing_power_matrix_rows<field_type> preprocessing_powers_;
    preprocessing_lookup_matrix_rows<field_type> preprocessing_lookups_;

    chronological_witness_commitment<Hasher> witness_commitment_;
    flat_row_commitment<Hasher> preprocessing_commitment_;
    flat_row_commitment<Hasher> lookup_commitment_;
    std::optional<constraint_tests<field_type>> tests_;
    randomness_fingerprint_accumulator<field_type> randomness_fingerprint_;
    stage6_sampling sampling_;
};

} // namespace detail
} // namespace ligero::core::preprocessing

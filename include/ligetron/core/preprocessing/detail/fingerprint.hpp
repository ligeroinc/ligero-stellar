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

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <vector>

#include <ligetron/core/preprocessing/common.hpp>
#include <ligetron/core/preprocessing/detail/encoder.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>

#include <wgpu.hpp>

namespace ligero::core::preprocessing::detail {

/** Builds both encoded terms of the stage-2 randomness fingerprint during stage 6. */
template <ff::FiniteField Field>
class randomness_fingerprint_accumulator {
public:
    using field_type = Field;

    static constexpr size_t num_u64_limbs = ff::field_traits<field_type>::num_u64_limbs;

    void initialize(webgpu_context& executor, const field_type& column_base,
                    std::span<const webgpu::buffer_view> witness_randomness,
                    std::span<const webgpu::buffer_view> preprocessing_matrix,
                    std::span<const webgpu::buffer_view> preprocessing_powers) {
        assert(witness_randomness.size() == witness_bindings_.size());
        assert(preprocessing_matrix.size() >= 1);
        assert(preprocessing_powers.size() >= 3);
        executor_ = &executor;
        // Column 0 is reserved for affine instance terms, so physical witness
        // columns start with s^1, not s^0. Each later row advances this encoded
        // sequence by message_size columns.
        row_scale_ = field_type{1u};
        field_type::powm_ui(row_stride_, column_base,
                            static_cast<uint32_t>(executor.message_size()));
        column_power_limbs_.resize(executor.message_size() * num_u64_limbs);

        base_column_power_codeword_ = executor.make_codeword_buffer();
        scaled_column_power_codeword_ = executor.make_codeword_buffer();
        encoded_witness_term_ = executor.make_codeword_buffer();
        encoded_preprocessing_term_ = executor.make_codeword_buffer();
        executor.clear_buffer(encoded_witness_term_);
        executor.clear_buffer(encoded_preprocessing_term_);

        field_type column_power = column_base;
        auto output = column_power_limbs_.begin();
        for ([[maybe_unused]] size_t column : std::views::indices(executor.message_size())) {
            column_power.export_limbs(output, num_u64_limbs);
            output += num_u64_limbs;
            column_power *= column_base;
        }
        executor.write_buffer_clear(base_column_power_codeword_, column_power_limbs_.data(),
                                    column_power_limbs_.size());
        column_power_encoder_ =
            encoder::builder(executor).encode(base_column_power_codeword_).build();
        column_power_encoder_.run();
        column_scale_binding_ = executor.bind_eltwise2(base_column_power_codeword_,
                                                       scaled_column_power_codeword_);
        for (size_t row : std::views::indices(witness_bindings_.size())) {
            witness_bindings_[row] = executor.bind_eltwise3(
                witness_randomness[row], scaled_column_power_codeword_,
                encoded_witness_term_);
        }
        preprocessing_binding_ = executor.bind_eltwise3(
            preprocessing_matrix[0], preprocessing_powers[2],
            encoded_preprocessing_term_);
    }

    void accumulate_linear_witness_row() { accumulate_witness_row(0); }

    void accumulate_quadratic_witness_rows() {
        for (size_t row : std::views::indices(witness_bindings_.size())) {
            accumulate_witness_row(row);
        }
    }

    void accumulate_preprocessing_matrix_row() {
        executor_->EltwiseFMAMod(preprocessing_binding_);
    }

    void copy_to(proof& sink) const {
        sink.host_encoded_randomness_fingerprint_witness_term_ =
            executor_->template copy_to_host<uint32_t>(encoded_witness_term_);
        sink.host_encoded_randomness_fingerprint_preprocessing_term_ =
            executor_->template copy_to_host<uint32_t>(encoded_preprocessing_term_);
    }

private:
    void accumulate_witness_row(size_t row) {
        executor_->EltwiseMultMod(column_scale_binding_, row_scale_.data());
        executor_->EltwiseFMAMod(witness_bindings_[row]);
        row_scale_ *= row_stride_;
    }

private:
    webgpu_context* executor_ = nullptr;
    field_type row_scale_{};
    field_type row_stride_{};
    std::vector<uint64_t> column_power_limbs_;

    webgpu::buffer_view base_column_power_codeword_;
    webgpu::buffer_view scaled_column_power_codeword_;
    webgpu::buffer_view encoded_witness_term_;
    webgpu::buffer_view encoded_preprocessing_term_;
    std::array<webgpu::buffer_binding, 3> witness_bindings_;
    webgpu::buffer_binding column_scale_binding_;
    webgpu::buffer_binding preprocessing_binding_;
    encoder column_power_encoder_;
};

} // namespace ligero::core::preprocessing::detail

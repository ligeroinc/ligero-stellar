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

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <utility>
#include <vector>

#include <ligetron/core/preprocessing/common.hpp>
#include <ligetron/core/preprocessing/detail/encoder.hpp>
#include <ligetron/core/preprocessing/detail/lookup.hpp>
#include <ligetron/core/preprocessing/detail/modexp.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>

#include <util/log.hpp>
#include <wgpu.hpp>

namespace ligero::core::preprocessing::detail {

/** Encodes the value field of witness-matrix rows. */
template <ff::FiniteField Field>
class witness_value_matrix_rows {
public:
    using field_type = Field;

    static constexpr size_t row_count = 3;
    static constexpr size_t num_u64_limbs = ff::field_traits<field_type>::num_u64_limbs;

    void initialize(webgpu_context& executor) {
        executor_ = &executor;
        // Encoding masks occupy [message_size, padding_size); only the codeword
        // suffix beyond padding is cleared directly on the device.
        limbs_.resize(executor.padding_size() * num_u64_limbs);

        for (auto& buffer : encoded_) {
            buffer = executor.make_codeword_buffer();
        }

        linear_encoder_ = encoder::builder(executor).encode(encoded_[0]).build();
        quadratic_encoder_ = encoder::builder(executor)
                                 .encode(encoded_[0])
                                 .encode(encoded_[1])
                                 .encode(encoded_[2])
                                 .build();
    }

    template <typename WitnessRange>
    void prepare_linear(const WitnessRange& witnesses) {
        export_values(witnesses, [](const auto& witness) -> const auto& { return witness->val(); });
        executor_->write_buffer_clear(encoded_[0], limbs_.data(), limbs_.size());
        linear_encoder_.run();
    }

    template <typename RelationRange>
    void prepare_quadratic(const RelationRange& relations) {
        for (size_t row = 0; row < row_count; ++row) {
            export_values(relations, [row](const auto& relation) -> const auto& {
                return relation[row]->val();
            });
            executor_->write_buffer_clear(encoded_[row], limbs_.data(), limbs_.size());
        }
        quadratic_encoder_.run();
    }

    std::span<const webgpu::buffer_view> linear() const noexcept { return {encoded_.data(), 1}; }

    std::span<const webgpu::buffer_view> quadratic() const noexcept { return encoded_; }

private:
    template <typename Range, typename Projection>
    void export_values(const Range& range, Projection project) {
        std::ranges::fill(limbs_, uint64_t{0});
        auto output = limbs_.begin();
        for (const auto& item : range) {
            project(item).export_limbs(output, num_u64_limbs);
            output += num_u64_limbs;
        }
    }

private:
    webgpu_context* executor_ = nullptr;
    std::array<webgpu::buffer_view, row_count> encoded_;
    encoder linear_encoder_, quadratic_encoder_;
    std::vector<uint64_t> limbs_;
};

/** Encodes witness-matrix rows after reducing each wire to sum(coeff * r^exp). */
template <ff::FiniteField Field>
class witness_randomness_matrix_rows {
public:
    using field_type = Field;

    static constexpr size_t row_count = 3;
    static constexpr size_t num_u64_limbs = ff::field_traits<field_type>::num_u64_limbs;

    void initialize(webgpu_context& executor, const field_type& evaluation_base) {
        executor_ = &executor;
        exponents_.resize(executor.message_size());
        coefficients_.resize(executor.message_size() * num_u64_limbs);

        exponent_buffer_ = executor.make_device_buffer(executor.message_size() * sizeof(uint32_t));
        coefficient_buffer_ = executor.make_message_buffer();

        for (size_t row = 0; row < row_count; ++row) {
            encoded_[row] = executor.make_codeword_buffer();
            reducers_[row].init(executor, evaluation_base, exponent_buffer_, coefficient_buffer_,
                                encoded_[row].slice_bytes(0, executor.message_bytes()));
        }

        linear_encoder_ = encoder::builder(executor).encode(encoded_[0]).build();
        quadratic_encoder_ = encoder::builder(executor)
                                 .encode(encoded_[0])
                                 .encode(encoded_[1])
                                 .encode(encoded_[2])
                                 .build();
    }

    template <typename WitnessRange>
    void prepare_linear(const WitnessRange& witnesses) {
        reduce_row(
            witnesses, [](const auto& witness) -> const auto& { return witness->rand(); },
            reducers_[0], encoded_[0]);
        linear_encoder_.run();
    }

    template <typename RelationRange>
    void prepare_quadratic(const RelationRange& relations) {
        for (size_t row = 0; row < row_count; ++row) {
            reduce_row(
                relations,
                [row](const auto& relation) -> const auto& { return relation[row]->rand(); },
                reducers_[row], encoded_[row]);
        }
        quadratic_encoder_.run();
    }

    std::span<const webgpu::buffer_view> linear() const noexcept { return {encoded_.data(), 1}; }

    std::span<const webgpu::buffer_view> quadratic() const noexcept { return encoded_; }

private:
    template <typename Range, typename Projection>
    void reduce_row(const Range& range, Projection project, modexp& reducer,
                    webgpu::buffer_view output) {
        executor_->clear_buffer(output);

        const size_t active_count =
            std::min<size_t>(executor_->message_size(), std::ranges::size(range));
        size_t rounds = 0;
        for (size_t i = 0; i < active_count; ++i) {
            rounds = std::max(rounds, project(range[i]).size());
        }

        for (size_t round = 0; round < rounds; ++round) {
            std::ranges::fill(exponents_, uint32_t{0});
            std::ranges::fill(coefficients_, uint64_t{0});

            auto coefficient = coefficients_.begin();
            for (size_t i = 0; i < active_count; ++i) {
                const auto& randomness = project(range[i]);
                if (round < randomness.size()) {
                    exponents_[i] = randomness[round]->exp;
                    randomness[round]->coeff.export_limbs(coefficient, num_u64_limbs);
                }
                coefficient += num_u64_limbs;
            }

            executor_->write_buffer_clear(exponent_buffer_, exponents_.data(), exponents_.size());
            executor_->write_buffer_clear(coefficient_buffer_, coefficients_.data(),
                                          coefficients_.size());
            reducer.mac_powm();
        }
    }

private:
    webgpu_context* executor_ = nullptr;
    std::array<webgpu::buffer_view, row_count> encoded_;
    std::array<modexp, row_count> reducers_;
    encoder linear_encoder_, quadratic_encoder_;

    webgpu::buffer_view exponent_buffer_, coefficient_buffer_;
    std::vector<uint32_t> exponents_;
    std::vector<uint64_t> coefficients_;
};

/** Encodes all five fields of a flattened preprocessing-matrix row. */
template <ff::FiniteField Field>
class preprocessing_matrix_rows {
public:
    using field_type = Field;

    static constexpr size_t row_count = 5;
    static constexpr size_t num_u64_limbs = ff::field_traits<field_type>::num_u64_limbs;

    void initialize(webgpu_context& executor) {
        executor_ = &executor;
        row_limb_count_ = executor.padding_size() * num_u64_limbs;
        // Keep the five output rows contiguous so prepare() can populate all
        // metadata during one traversal of the pointer-heavy matrix row.
        limbs_.resize(row_count * row_limb_count_);

        auto builder = encoder::builder(executor);
        for (auto& buffer : encoded_) {
            buffer = executor.make_codeword_buffer();
            builder.encode(buffer);
        }
        encoder_ = builder.build();
    }

    template <typename MatrixRow>
    void prepare(const MatrixRow& row) {
        std::ranges::fill(limbs_, uint64_t{0});

        auto coefficient = limbs_.begin();
        auto exponent = coefficient + row_limb_count_;
        auto exponent_count = exponent + row_limb_count_;
        auto column = exponent_count + row_limb_count_;
        auto column_count = column + row_limb_count_;
        for (const auto& item : row) {
            item->coeff.export_limbs(coefficient, num_u64_limbs);
            *exponent = item->exp;
            *exponent_count = item->exp_count;
            *column = item->col;
            *column_count = item->col_count;

            coefficient += num_u64_limbs;
            exponent += num_u64_limbs;
            exponent_count += num_u64_limbs;
            column += num_u64_limbs;
            column_count += num_u64_limbs;
        }

        for (size_t i = 0; i < row_count; ++i) {
            executor_->write_buffer_clear(encoded_[i], limbs_.data() + i * row_limb_count_,
                                          row_limb_count_);
        }
        encoder_.run();
    }

    std::span<const webgpu::buffer_view> encoded() const noexcept { return encoded_; }

private:
    webgpu_context* executor_ = nullptr;
    std::array<webgpu::buffer_view, row_count> encoded_;
    detail::encoder encoder_;
    size_t row_limb_count_ = 0;
    std::vector<uint64_t> limbs_;
};

/** Builds and encodes (r^exp, s^col, r^exp * s^col) matrix rows. */
template <ff::FiniteField Field>
class preprocessing_power_matrix_rows {
public:
    using field_type = Field;

    static constexpr size_t row_count = 3;

    void initialize(webgpu_context& executor, const field_type& r, const field_type& s) {
        executor_ = &executor;
        exponents_.resize(executor.message_size());
        columns_.resize(executor.message_size());
        exponent_buffer_ = executor.make_device_buffer(executor.message_size() * sizeof(uint32_t));

        auto builder = encoder::builder(executor);
        for (auto& buffer : encoded_) {
            buffer = executor.make_codeword_buffer();
            builder.encode(buffer);
        }
        encoder_ = builder.build();

        r_power_.init(executor, r, exponent_buffer_,
                      encoded_[0].slice_bytes(0, executor.message_bytes()));
        s_power_.init(executor, s, exponent_buffer_,
                      encoded_[1].slice_bytes(0, executor.message_bytes()));
        multiply_ = executor.bind_eltwise3(encoded_[0], encoded_[1], encoded_[2]);
    }

    template <typename MatrixRow>
    void prepare(const MatrixRow& row) {
        std::ranges::fill(exponents_, uint32_t{0});
        std::ranges::fill(columns_, uint32_t{0});
        for (size_t i = 0; i < row.size(); ++i) {
            exponents_[i] = row[i]->exp;
            columns_[i] = row[i]->col;
        }

        for (auto buffer : encoded_) {
            executor_->clear_buffer(buffer);
        }

        executor_->write_buffer_clear(exponent_buffer_, exponents_.data(), exponents_.size());
        r_power_.powm();
        executor_->write_buffer_clear(exponent_buffer_, columns_.data(), columns_.size());
        s_power_.powm();

        executor_->EltwiseMultMod(multiply_);
        encoder_.run();
    }

    std::span<const webgpu::buffer_view> encoded() const noexcept { return encoded_; }

private:
    webgpu_context* executor_ = nullptr;
    std::array<webgpu::buffer_view, row_count> encoded_;
    detail::encoder encoder_;
    detail::modexp r_power_, s_power_;
    webgpu::buffer_binding multiply_;
    webgpu::buffer_view exponent_buffer_;
    std::vector<uint32_t> exponents_, columns_;
};

/** Builds the lookup transcript derived from preprocessing-matrix rows. */
template <ff::FiniteField Field>
class preprocessing_lookup_matrix_rows {
public:
    using field_type = Field;

    static constexpr size_t row_count = 8;
    static constexpr size_t num_u64_limbs = ff::field_traits<field_type>::num_u64_limbs;

    void initialize(webgpu_context& executor, lookup_randomness<field_type> randomness) {
        executor_ = &executor;

        auto builder = encoder::builder(executor);
        for (size_t i = 0; i < row_count; ++i) {
            messages_[i] = executor.make_message_buffer();
            encoded_[i] = executor.make_codeword_buffer();
            builder.encode(encoded_[i]);
        }
        encoder_ = builder.build();
        lookup_.init(executor, randomness, {messages_.begin(), messages_.end()});

        // The accumulator state before the first lookup row is the constant-one
        // codeword. Keeping that identity encoded makes the same proof state
        // valid when the transcript contains zero rows.
        const field_type identity{1u};
        executor.write_limbs(encoded_[6], identity.data(), executor.encoding_size());
        executor.write_limbs(encoded_[7], identity.data(), executor.encoding_size());
    }

    template <typename MatrixRow>
    void prepare(const MatrixRow& row) {
        lookup_.run(row);
        encode_current_rows();
    }

    std::span<const webgpu::buffer_view> encoded() const noexcept { return encoded_; }

    template <typename ExponentCounts, typename ColumnCounts, typename Consumer>
    void prepare_balancing_lookup_rows(const ExponentCounts& exponent_counts,
                                       const ColumnCounts& column_counts, Consumer&& consume) {
        const size_t message_size = executor_->message_size();
        const auto indexed_nonzero = [](const auto& counts) {
            return std::views::iota(size_t{0}, counts.size()) |
                   std::views::filter(
                       [&counts](size_t index) { return counts[index] != 0u; }) |
                   std::views::transform([&counts](size_t index) {
                       return std::pair{static_cast<uint32_t>(index), counts[index]};
                   });
        };
        auto exponent_entries = indexed_nonzero(exponent_counts);
        auto column_entries = indexed_nonzero(column_counts);
        auto exp_iter = exponent_entries.begin();
        auto col_iter = column_entries.begin();
        const auto exp_end = exponent_entries.end();
        const auto col_end = column_entries.end();

        while (exp_iter != exp_end || col_iter != col_end) {
            const auto exp_next = std::ranges::next(exp_iter, message_size, exp_end);
            const auto col_next = std::ranges::next(col_iter, message_size, col_end);
            lookup_.run_balance(std::ranges::subrange(exp_iter, exp_next),
                                std::ranges::subrange(col_iter, col_next));
            encode_current_rows();
            consume();
            exp_iter = exp_next;
            col_iter = col_next;
        }
    }

    void copy_final_accumulator_rows(proof& sink) const {
        sink.host_encoded_lookup_lhs_accumulator_ =
            executor_->template copy_to_host<uint32_t>(encoded_[6]);
        sink.host_encoded_lookup_rhs_accumulator_ =
            executor_->template copy_to_host<uint32_t>(encoded_[7]);
    }

    void log_final_accumulator_products() const {
        const field_type lhs = grand_product(messages_[6]);
        const field_type rhs = grand_product(messages_[7]);
        LIGERO_LOG_DEBUG << "lookup grand product lhs: " << lhs;
        LIGERO_LOG_DEBUG << "lookup grand product rhs: " << rhs;
        LIGERO_LOG_DEBUG << "lookup grand product equal: " << (lhs == rhs);
    }

private:
    void encode_current_rows() {
        for (size_t i = 0; i < row_count; ++i) {
            executor_->copy_buffer_clear(messages_[i], encoded_[i]);
        }
        encoder_.run();
    }

    field_type grand_product(webgpu::buffer_view buffer) const {
        const auto limbs = executor_->template copy_to_host<uint64_t>(buffer);
        field_type product{1u};
        for (size_t i = 0; i < executor_->message_size(); ++i) {
            const auto begin = limbs.begin() + i * num_u64_limbs;
            field_type value;
            value.import_limbs(begin, begin + num_u64_limbs);
            product *= value;
        }
        return product;
    }

private:
    webgpu_context* executor_ = nullptr;
    std::array<webgpu::buffer_view, row_count> messages_, encoded_;
    detail::encoder encoder_;
    detail::lookup_impl<field_type> lookup_;
};

} // namespace ligero::core::preprocessing::detail

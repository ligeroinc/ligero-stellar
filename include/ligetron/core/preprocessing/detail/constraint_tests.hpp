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
#include <span>

#include <ligetron/core/preprocessing/common.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/power_sequence.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>
#include <ligetron/webgpu/buffer_view.hpp>

#include <wgpu.hpp>

namespace ligero::core::preprocessing::detail {

/** Aggregates witness and preprocessing constraints produced in stage 5/6. */
template <ff::FiniteField Field>
class constraint_tests {
public:
    using field_type = Field;

    constraint_tests(webgpu_context& executor, field_type rho,
                     std::span<const webgpu::buffer_view> values,
                     std::span<const webgpu::buffer_view> randomness,
                     std::span<const webgpu::buffer_view> powers,
                     std::span<const webgpu::buffer_view> lookups)
        : executor_(executor), linear_code_challenges_(rho, 1u),
          quadratic_code_challenges_(rho, 1u), quadratic_challenges_(rho, 1u),
          power_challenges_(rho, 1u), lookup_challenges_(std::move(rho), 1u) {
        code_test_ = executor.make_codeword_buffer();
        linear_test_ = executor.make_codeword_buffer();
        quadratic_test_ = executor.make_codeword_buffer();
        executor.clear_buffer(code_test_);
        executor.clear_buffer(linear_test_);
        executor.clear_buffer(quadratic_test_);

        for (size_t row = 0; row < 3; ++row) {
            code_bindings_[row] = executor.bind_eltwise2(values[row], code_test_);
            linear_bindings_[row] =
                executor.bind_eltwise3(values[row], randomness[row], linear_test_);
        }

        value_quadratic_ = executor.bind_eltwise4(values[0], values[1], values[2], quadratic_test_);
        power_quadratic_ = executor.bind_eltwise4(powers[0], powers[1], powers[2], quadratic_test_);
        lookup_02_quadratic_ =
            executor.bind_eltwise4(lookups[0], lookups[2], lookups[4], quadratic_test_);
        lookup_13_quadratic_ =
            executor.bind_eltwise4(lookups[1], lookups[3], lookups[5], quadratic_test_);

        previous_lookup_lhs_ = executor.make_codeword_buffer();
        previous_lookup_rhs_ = executor.make_codeword_buffer();
        const field_type identity{1u};
        executor.write_limbs(previous_lookup_lhs_, identity.data(), executor.encoding_size());
        executor.write_limbs(previous_lookup_rhs_, identity.data(), executor.encoding_size());
        lookup_lhs_quadratic_ =
            executor.bind_eltwise4(lookups[4], previous_lookup_lhs_, lookups[6], quadratic_test_);
        lookup_rhs_quadratic_ =
            executor.bind_eltwise4(lookups[5], previous_lookup_rhs_, lookups[7], quadratic_test_);
    }

    void test_linear_row() {
        const auto challenge = linear_code_challenges_.next();
        executor_.EltwiseFMAMod(code_bindings_[0], challenge.data());
        executor_.EltwiseFMAMod(linear_bindings_[0]);
    }

    void test_quadratic_row() {
        for (size_t row = 0; row < 3; ++row) {
            const auto code_challenge = quadratic_code_challenges_.next();
            executor_.EltwiseFMAMod(code_bindings_[row], code_challenge.data());
            executor_.EltwiseFMAMod(linear_bindings_[row]);
        }
        const auto challenge = quadratic_challenges_.next();
        executor_.EltwiseQuadraticTest(value_quadratic_, challenge.data());
    }

    void test_matrix_row(std::span<const webgpu::buffer_view> lookups) {
        const auto power_challenge = power_challenges_.next();
        executor_.EltwiseQuadraticTest(power_quadratic_, power_challenge.data());

        test_lookup_row(lookups);
    }

    void test_lookup_row(std::span<const webgpu::buffer_view> lookups) {
        const auto lookup_challenge = lookup_challenges_.next();
        executor_.EltwiseQuadraticTest(lookup_02_quadratic_, lookup_challenge.data());
        executor_.EltwiseQuadraticTest(lookup_13_quadratic_, lookup_challenge.data());
        executor_.EltwiseQuadraticTest(lookup_lhs_quadratic_, lookup_challenge.data());
        executor_.EltwiseQuadraticTest(lookup_rhs_quadratic_, lookup_challenge.data());

        executor_.copy_buffer_to_buffer(lookups[6], previous_lookup_lhs_);
        executor_.copy_buffer_to_buffer(lookups[7], previous_lookup_rhs_);
    }

    void copy_to(proof& sink) const {
        sink.host_encoded_code_test_ = executor_.template copy_to_host<uint32_t>(code_test_);
        sink.host_encoded_linear_test_ = executor_.template copy_to_host<uint32_t>(linear_test_);
        sink.host_encoded_quadratic_test_ =
            executor_.template copy_to_host<uint32_t>(quadratic_test_);
    }

private:
    webgpu_context& executor_;
    ff::power_sequence<field_type> linear_code_challenges_;
    ff::power_sequence<field_type> quadratic_code_challenges_;
    ff::power_sequence<field_type> quadratic_challenges_;
    ff::power_sequence<field_type> power_challenges_;
    ff::power_sequence<field_type> lookup_challenges_;

    webgpu::buffer_view code_test_, linear_test_, quadratic_test_;
    std::array<webgpu::buffer_binding, 3> code_bindings_, linear_bindings_;
    webgpu::buffer_binding value_quadratic_, power_quadratic_;
    webgpu::buffer_binding lookup_02_quadratic_, lookup_13_quadratic_;

    webgpu::buffer_view previous_lookup_lhs_, previous_lookup_rhs_;
    webgpu::buffer_binding lookup_lhs_quadratic_, lookup_rhs_quadratic_;
};

} // namespace ligero::core::preprocessing::detail

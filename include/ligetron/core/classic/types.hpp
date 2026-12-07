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

#include <array>
#include <cstdint>
#include <vector>

namespace ligero::core::classic {

template <typename Digest>
struct stage1_data_sink {
    using digest_type = Digest;
    std::vector<digest_type> digests;
};

struct stage2_data_sink {
    bool is_codeword_valid;
    bool is_linear_valid;
    bool is_quadratic_valid;
    std::array<uint32_t, 8> sample_seed;
    std::vector<uint32_t> sample_index;
    std::vector<uint32_t> codeword_test;
    std::vector<uint32_t> linear_test;
    std::vector<uint32_t> quadratic_test;
};

struct verifier_data_sink {
    bool is_prover_codeword_valid;
    bool is_verifier_codeword_equal;

    bool is_prover_linear_valid;
    bool is_verifier_linear_equal;

    bool is_prover_quadratic_valid;
    bool is_verifier_quadratic_equal;
};

} // namespace ligero::core::classic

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
#include <vector>

#include <ligetron/core/preprocessing/sampled_row.hpp>
#include <ligetron/ff/concepts.hpp>
#include <zkp/hash.hpp>
#include <zkp/merkle_tree.hpp>

namespace ligero::core::preprocessing {

template <ff::FiniteField Field>
struct lookup_randomness {
    Field r, s;
    Field X, A, B, C, D;
};

struct proof {
    using field_element_limbs = std::array<uint32_t, 8>;

    vm::zkp::sha256::digest stage0_root;
    vm::zkp::merkle_tree<vm::zkp::sha256>::decommitment stage0_decommit;

    vm::zkp::sha256::digest stage1_root;
    vm::zkp::merkle_tree<vm::zkp::sha256>::decommitment stage1_decommit;

    vm::zkp::sha256::digest stage2_root;
    vm::zkp::merkle_tree<vm::zkp::sha256>::decommitment stage2_decommit;

    vm::zkp::sha256::digest stage3_root;
    vm::zkp::merkle_tree<vm::zkp::sha256>::decommitment stage3_decommit;

    vm::zkp::sha256::digest stage4_root;
    vm::zkp::merkle_tree<vm::zkp::sha256>::decommitment stage4_decommit;

    field_element_limbs instance_sum{};
    std::vector<sampled_row> sampled_stage0_rows_;
    std::vector<sampled_row> sampled_stage1_rows_;
    std::vector<sampled_row> sampled_stage2_rows_;
    std::vector<sampled_row> sampled_stage3_rows_;
    std::vector<sampled_row> sampled_stage4_rows_;
    std::vector<uint32_t> host_encoded_lookup_lhs_accumulator_;
    std::vector<uint32_t> host_encoded_lookup_rhs_accumulator_;
    std::vector<uint32_t> host_encoded_code_test_;
    std::vector<uint32_t> host_encoded_linear_test_;
    std::vector<uint32_t> host_encoded_quadratic_test_;
    std::vector<uint32_t> host_encoded_randomness_fingerprint_witness_term_;
    std::vector<uint32_t> host_encoded_randomness_fingerprint_preprocessing_term_;
};

} // namespace ligero::core::preprocessing

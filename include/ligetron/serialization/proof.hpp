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

#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <ligetron/core/preprocessing/common.hpp>
#include <params.hpp>
#include <zkp/merkle_tree.hpp>

namespace ligero::serialization {

struct proof_metadata {
    std::string prover_version;
    vm::params::hasher::digest program_hash;
    uint32_t packing_size = 0u;
    uint32_t codeword_size = 0u;
    uint32_t sample_size = 0u;
    uint32_t security_level = 0u;
};

struct classic_proof_payload {
    vm::params::hasher::digest merkle_root;
    std::vector<uint32_t> encoded_code_limbs;
    std::vector<uint32_t> encoded_linear_limbs;
    std::vector<uint32_t> encoded_quadratic_limbs;
    vm::zkp::merkle_tree<vm::params::hasher>::decommitment decommitment;
    std::vector<uint32_t> sampled_data;
};

using preprocessing_proof_payload = core::preprocessing::proof;

struct classic_proof {
    proof_metadata metadata;
    classic_proof_payload payload;
};

struct preprocessing_proof {
    proof_metadata metadata;
    preprocessing_proof_payload payload;
};

using proof = std::variant<classic_proof, preprocessing_proof>;

std::string serialize(const classic_proof& value);
std::string serialize(const preprocessing_proof& value);
std::string serialize(const proof& value);

proof deserialize(std::string_view data);

} // namespace ligero::serialization

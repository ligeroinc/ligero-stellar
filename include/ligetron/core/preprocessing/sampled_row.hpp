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
#include <vector>

namespace ligero::core::preprocessing {

/** Identifies the sampled field rows stored by one proof record. */
enum class sampled_row_tag : uint8_t {
    invalid,
    stage0_preprocessing_matrix,
    stage1_linear_witness,
    stage1_quadratic_witness,
    stage2_linear_randomness,
    stage2_quadratic_randomness,
    stage3_preprocessing_powers,
    stage4_lookup,
};

/** Number of sampled field rows packed by a tagged proof record. */
constexpr size_t sampled_row_field_count(sampled_row_tag tag) {
    switch (tag) {
    case sampled_row_tag::invalid:
        return 0;
    case sampled_row_tag::stage0_preprocessing_matrix:
        return 5;
    case sampled_row_tag::stage1_linear_witness:
    case sampled_row_tag::stage2_linear_randomness:
        return 1;
    case sampled_row_tag::stage1_quadratic_witness:
    case sampled_row_tag::stage2_quadratic_randomness:
    case sampled_row_tag::stage3_preprocessing_powers:
        return 3;
    case sampled_row_tag::stage4_lookup:
        return 8;
    }
    return 0;
}

/**
 * Sampled openings produced by one pipeline event.
 *
 * `flattened_limbs` is field-row-major: all sampled field elements from the
 * first row, followed by all samples from the remaining rows.
 */
struct sampled_row {
    sampled_row_tag tag = sampled_row_tag::invalid;
    std::vector<uint32_t> flattened_limbs;
};

} // namespace ligero::core::preprocessing

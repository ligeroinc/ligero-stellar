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

#include <cstdint>

#include <ligetron/ff/concepts.hpp>

namespace ligero::ff {

template <FiniteFieldPolicy> struct field_element;

template <FiniteFieldConfig Policy>
struct field_traits {
    using policy_type  = Policy;
    using storage_type = typename Policy::storage_type;

    static constexpr size_t num_bits  = Policy::num_bits;
    static constexpr size_t num_bytes = Policy::num_bytes;
    static constexpr size_t num_rounded_bits =
        sizeof(unsigned char) * Policy::num_bytes;

    static constexpr size_t num_u32_limbs =
        (Policy::num_bytes + sizeof(uint32_t) - 1) / sizeof(uint32_t);
    static constexpr size_t num_u64_limbs =
        (Policy::num_bytes + sizeof(uint64_t) - 1) / sizeof(uint64_t);
};

template <FiniteFieldConfig Config>
struct field_traits<field_element<Config>> : field_traits<Config> {};

} // namespace ligero::ff

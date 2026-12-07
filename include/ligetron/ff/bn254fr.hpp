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

#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/prime_field.hpp>
#include <ligetron/ff/field_element.hpp>

namespace ligero {
namespace ff {
namespace bn254 {

struct scalar_field : prime_field_gmp<scalar_field> {
    using typename prime_field_gmp<scalar_field>::storage_type;

    static constexpr size_t num_bits  = 254;
    static constexpr size_t num_bytes = 32;

    static const storage_type& modulus() {
        static const storage_type m("21888242871839275222246405745257275088548364400416034343698204186575808495617");
        return m;
    }

    static const storage_type& barrett_factor() {
        static const storage_type m("38284845454613504619394467267190322316714506535725634610690744705837986343205");
        return m;
    }

    static const storage_type& montgomery_factor() {
        static const storage_type m("63337608412835713303214155666321450302732274313949655463074949594303195774977");
        return m;
    }
};

static_assert(ff::FiniteFieldPolicy<scalar_field>);

}  // namespace bn254

using bn254fr = field_element<bn254::scalar_field>;

static_assert(ff::FiniteField<bn254fr>);

}  // namespace ff
}  // namespace ligero

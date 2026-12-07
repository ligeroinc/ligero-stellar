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

#include <format>
#include <ostream>

#include <ligetron/ff/concepts.hpp>

namespace ligero::core::preprocessing {

// A monomial with coefficient 0
struct zero_monomial {};

// A monomial with coefficient 1
struct monic_monomial {
    uint32_t exp;
    uint32_t col;
    uint32_t exp_count;
    uint32_t col_count;

    void reset();
};

// A monomial with an arbitrary coefficient
template <ff::FiniteField Field>
struct monomial : monic_monomial {
    Field coeff;

    void reset();
};

template <ff::FiniteField Field>
void monomial<Field>::reset() {
    monic_monomial::reset();
    coeff.set_zero();
}

template <ff::FiniteField Field>
inline std::ostream& operator<<(std::ostream& os, const monomial<Field>& r) {
    os << r.coeff << " * r^" << r.exp;
    os << std::format(
        " exp_count={}, col={}, col_count={}", r.exp_count, r.col, r.col_count);
    return os;
}

} // namespace ligero::core::preprocessing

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
#include <util/log.hpp>

namespace ligero::ff {

/**
 * @brief Generates successive powers of a finite-field element.
 *
 * The sequence starts at `base^starting_exponent`. Each call to next() or
 * operator() returns the current power and advances the sequence by one:
 *
 * @code
 * power_sequence powers{base, 1};
 *
 * powers(); // base^1
 * powers(); // base^2
 * powers(); // base^3
 * @endcode
 *
 * After construction, advancing the sequence requires only one field
 * multiplication per element. The initial value is computed using the field's
 * exponentiation routine.
 *
 * @tparam Field A type satisfying ff::FiniteField.
 *
 * @note This class is stateful and is not safe for concurrent access without
 *       external synchronization.
 */
template <ff::FiniteField Field>
struct power_sequence {
    using field_type = Field;
    using counter_type = uint32_t;

    power_sequence() = delete;

    explicit power_sequence(field_type base, counter_type starting_exponent = 0u)
        : base_(std::move(base)) {
        field_type::powm_ui(current_, base_, starting_exponent);
    }

    [[nodiscard]]
    field_type operator()() {
        return next();
    }

    [[nodiscard]]
    const field_type& current() const noexcept {
        return current_;
    }

    [[nodiscard]]
    field_type next() {
        field_type out = current_;
        current_ *= base_;
        return out;
    }

private:
    field_type base_;
    field_type current_;
};

}; // namespace ligero::ff

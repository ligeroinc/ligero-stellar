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

#include <compare>

namespace ligero {
namespace util {

class sign {
    bool is_positive_{true};

    // Private constructor, used by our static factory methods.
    constexpr explicit sign(bool is_pos) noexcept : is_positive_(is_pos) {}

public:
    /**
     * @brief Default constructor. Initializes the sign to Positive.
     */
    constexpr sign() noexcept = default;

    /**
     * @brief Creates a sign with a Positive value.
     */
    [[nodiscard]] static constexpr sign positive() noexcept {
        return sign(true);
    }

    /**
     * @brief Creates a sign with a Negative value.
     */
    [[nodiscard]] static constexpr sign negative() noexcept {
        return sign(false);
    }

    [[nodiscard]] constexpr sign operator-() const noexcept {
        // Just flips the internal boolean
        return sign(!is_positive_);
    }

    [[nodiscard]] constexpr bool is_positive() const noexcept {
        return is_positive_;
    }

    [[nodiscard]] constexpr bool is_negative() const noexcept {
        return !is_positive_;
    }

    [[nodiscard]] constexpr int value() const noexcept {
        return is_positive_ ? 1 : -1;
    }

    constexpr auto operator<=>(const sign&) const noexcept = default;
};

} // namespace util
} // namespace ligero

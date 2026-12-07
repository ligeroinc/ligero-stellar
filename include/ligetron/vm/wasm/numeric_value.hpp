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

#include <concepts>
#include <cstdint>
#include <string>
#include <type_traits>

namespace ligero::vm::wasm {

enum class numeric_tag { i32, i64, f32, f64 };

struct numeric_value {
    numeric_value();

    template <std::integral T>
    numeric_value(T v) : bits_() {
        using unsigned_type = std::make_unsigned_t<T>;
        bits_ = static_cast<uint64_t>(static_cast<unsigned_type>(v));
    }

    numeric_value(float);
    numeric_value(double);

    template <std::integral T>
    numeric_value& operator=(T v) {
        using unsigned_type = std::make_unsigned_t<T>;
        bits_ = static_cast<uint64_t>(static_cast<unsigned_type>(v));
        return *this;
    }

    numeric_value& operator=(float f);
    numeric_value& operator=(double d);

    numeric_value(const numeric_value&)            = default;
    numeric_value& operator=(const numeric_value&) = default;
    numeric_value(numeric_value&&)                 = default;
    numeric_value& operator=(numeric_value&&)      = default;

    uint32_t as_u32() const;
    uint64_t as_u64() const;
    float as_f32() const;
    double as_f64() const;

    std::string to_string(numeric_tag) const;

private:
    uint64_t bits_; // bit pattern for i32/i64/f32/f64
};

} // namespace ligero::vm::wasm

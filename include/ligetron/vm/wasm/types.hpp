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
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace ligero::vm::wasm {

// Name
/* ------------------------------------------------------------ */
using name_t = std::string;

// Numeric Types
/* ------------------------------------------------------------ */
using u8  = uint8_t;
using s8  = int8_t;
using u16 = uint16_t;
using s16 = int16_t;
using u32 = uint32_t;
using s32 = int32_t;
using u64 = uint64_t;
using s64 = int64_t;

using index_t   = u32;
using address_t = u64;

using reference_t = std::optional<index_t>;

struct exec_ok {};
struct exec_return {};
struct exec_exit {
    int exit_code = 0;
};
struct exec_jump {
    int label = 0;
};

struct exec_result {
    exec_result();
    exec_result(exec_ok ok);
    exec_result(exec_return ret);
    exec_result(exec_jump j);
    exec_result(exec_exit e);

    bool ok() const;
    bool is_exit() const;
    bool is_jump() const;
    bool is_return() const;

    int exit_code() const;

    bool has_unresolved_jump() const;

    bool unwind();

private:
    std::variant<exec_ok, exec_return, exec_jump, exec_exit> data_;
};

struct wasm_trap : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Numeric Types
/* ------------------------------------------------------------ */

enum class sign_kind : uint8_t { unspecified = 0, sign, unsign };

std::string to_string(sign_kind k);

// Vector Type
/* ------------------------------------------------------------ */
enum class vec_kind : uint8_t { v128 = 0x7B };

// Value Type
/* ------------------------------------------------------------ */
enum class value_kind : int32_t {
    unit      = 0,     // Void
    i32       = -0x01, // 0x7f
    i64       = -0x02, // 0x7e
    f32       = -0x03, // 0x7d
    f64       = -0x04, // 0x7c
    funcref   = -0x10, // 0x70,
    externref = -0x11, // 0x6f
    reference = -0x15, // 0x6b
};

size_t num_bits_of_kind(value_kind k);

// Function Type
/* ------------------------------------------------------------ */
struct function_kind {
    function_kind() = default;
    function_kind(std::vector<value_kind> param, std::vector<value_kind> ret);

    std::vector<value_kind> params;
    std::vector<value_kind> returns;
};

using block_kind = function_kind;

// Limits
/* ------------------------------------------------------------ */
struct limits {
    limits();
    limits(u64 init);
    limits(u64 init, u64 max);

    u64 min;
    std::optional<u64> max;
};

// Memory Type
/* ------------------------------------------------------------ */
struct memory_kind {
    memory_kind(limits l);

    limits limit;
};

// Table Type
/* ------------------------------------------------------------ */
struct table_kind {
    value_kind kind;
    limits limit;
};

// Global Type
/* ------------------------------------------------------------ */
struct global_kind {
    value_kind kind;
    bool mut = false;
};

// Extern Types
/* ------------------------------------------------------------ */
enum class extern_kind : uint8_t { func, table, mem, global };

// Host Modules
// --------------------------------------------------

using host_module_function = std::function<exec_result()>;

} // namespace ligero::vm::wasm

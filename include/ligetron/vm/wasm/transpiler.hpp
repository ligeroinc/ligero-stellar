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

#include <iostream>
#include <memory>
#include <optional>
#include <tuple>
#include <vector>

#include <wabt/ir.h>

#include <ligetron/vm/wasm/opcode.hpp>
#include <ligetron/vm/wasm/types.hpp>

namespace ligero::vm::wasm {

value_kind transpile_wabt_type(const wabt::Type& type);

// Forward declarations for functions used in the template below
std::optional<instr_ptr> transpile_struct(const wabt::Expr& expr);
std::optional<opcode> transpile_opcode(const wabt::Expr& expr);

template <typename T, typename... Args>
instr_ptr make_instr(Args&&...args) {
    return std::make_unique<T>(std::forward<Args>(args)...);
}

template <typename Iter>
std::vector<instr_ptr> transpile(Iter begin, Iter end) {
    static size_t id = 0; // Note: State persists across calls

    std::vector<instr_ptr> result;
    std::optional<basic_block> b;

    for (auto it = begin; it != end; ++it) {
        // We dereference the iterator to get the expression.
        // Assuming Iter yields something compatible with const wabt::Expr&
        if (auto r = transpile_struct(*it)) {
            if (b) {
                result.push_back(make_instr<basic_block>(std::move(*b)));
                b = std::nullopt;
            }

            result.push_back(std::move(*r));
        } else {
            auto op = transpile_opcode(*it);

            if (!op) {
                std::cerr << "Unexpected expr" << std::endl;
                std::abort();
            }

            if (!b) {
                b       = basic_block{};
                (*b).id = id++;
            }
            (*b).body.push_back(std::move(*op));
        }
    }

    if (b) {
        result.push_back(make_instr<basic_block>(std::move(*b)));
    }
    return result;
}

// Decoders
std::tuple<value_kind, u64> decode_constop(opcode i);
std::tuple<index_t> decode_index(opcode i);
std::tuple<index_t, index_t> decode_index2(opcode i);
std::tuple<value_kind, sign_kind, u64, u64> decode_opcode(opcode i);

} // namespace ligero::vm::wasm

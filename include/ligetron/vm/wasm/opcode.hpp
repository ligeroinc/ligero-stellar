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
#include <memory>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <ligetron/vm/wasm/types.hpp>

namespace ligero::vm::wasm {

struct opcode {
    enum kind {
        nop = 0,

        inn_const,
        inn_clz,
        inn_ctz,
        inn_popcnt,
        inn_eqz,
        inn_add,
        inn_sub,
        inn_mul,
        inn_div_sx,
        inn_rem_sx,
        inn_and,
        inn_or,
        inn_xor,
        inn_shl,
        inn_shr_sx,
        inn_rotl,
        inn_rotr,
        inn_eq,
        inn_ne,
        inn_lt_sx,
        inn_gt_sx,
        inn_le_sx,
        inn_ge_sx,
        inn_extend8_s,
        inn_extend16_s,
        i64_extend32_s,
        i64_extend_i32_sx,
        i32_wrap_i64,

        fnn_const,
        fnn_eq,
        fnn_ne,
        fnn_lt,
        fnn_gt,
        fnn_le,
        fnn_ge,
        fnn_abs,
        fnn_neg,
        fnn_ceil,
        fnn_floor,
        fnn_trunc,
        fnn_nearest,
        fnn_sqrt,
        fnn_add,
        fnn_sub,
        fnn_mul,
        fnn_div,
        fnn_min,
        fnn_max,
        fnn_copysign,

        f32_convert_i32_s,
        f32_convert_i32_u,
        f32_convert_i64_s,
        f32_convert_i64_u,
        f32_demote_f64,
        f64_convert_i32_s,
        f64_convert_i32_u,
        f64_convert_i64_s,
        f64_convert_i64_u,
        f64_promote_f32,

        i32_reinterpret_f32,
        i64_reinterpret_f64,
        f32_reinterpret_i32,
        f64_reinterpret_i64,

        i32_trunc_f32_s,
        i32_trunc_f32_u,
        i32_trunc_f64_s,
        i32_trunc_f64_u,
        i64_trunc_f32_s,
        i64_trunc_f32_u,
        i64_trunc_f64_s,
        i64_trunc_f64_u,

        i32_trunc_sat_f32_s,
        i32_trunc_sat_f32_u,
        i32_trunc_sat_f64_s,
        i32_trunc_sat_f64_u,
        i64_trunc_sat_f32_s,
        i64_trunc_sat_f32_u,
        i64_trunc_sat_f64_s,
        i64_trunc_sat_f64_u,

        inn_load,
        inn_store,
        inn_load8_sx,
        inn_load16_sx,
        i64_load32_sx,
        inn_store8,
        inn_store16,
        i64_store32,

        fnn_load,
        fnn_store,

        // Reference
        ref_null,
        ref_is_null,
        ref_func,

        // Parametric
        drop,
        select,

        // Variable
        local_get,
        local_set,
        local_tee,
        global_get,
        global_set,

        // Table
        table_get,
        table_set,
        table_size,
        table_grow,
        table_fill,
        table_copy,
        table_init,
        elem_drop,

        // Memory
        memory_size,
        memory_grow,
        memory_fill,
        memory_copy,
        memory_init,
        data_drop,

        unreachable,
        total_size
    };

    template <typename... Args>
    opcode(kind k, Args&&...args)
        : tag(k), args{static_cast<uint64_t>(args)...} {}

    // Removed constexpr to allow implementation in .cpp
    static std::string_view to_string(kind);

    kind tag;
    uint64_t args[4];
};

struct structured_instr;

using instr_ptr = std::unique_ptr<structured_instr>;

struct structured_instr {
    enum tag {
        basic_block,
        scoped_block,
        loop,
        if_then_else,
        br,
        br_if,
        br_table,
        call,
        call_indirect,
        ret
    };

    explicit structured_instr(tag t);
    virtual ~structured_instr() = default;

    virtual std::string name() const = 0;

    tag kind;
};

struct basic_block : structured_instr {
    basic_block();
    std::string name() const override;

    size_t id;
    std::vector<opcode> body;
};

struct scoped_block : structured_instr {
    scoped_block();
    std::string name() const override;

    std::string label;
    std::variant<index_t, block_kind> type;
    std::vector<instr_ptr> body;
};

struct loop : structured_instr {
    loop();
    std::string name() const override;

    std::string label;
    std::variant<index_t, block_kind> type;
    std::vector<instr_ptr> body;
};

struct if_then_else : structured_instr {
    if_then_else();
    std::string name() const override;

    std::string label;
    std::variant<index_t, block_kind> type;
    std::vector<instr_ptr> then_body;
    std::vector<instr_ptr> else_body;
};

struct br : structured_instr {
    br(index_t l);
    std::string name() const override;

    index_t label;
};

struct br_if : structured_instr {
    br_if(index_t l);
    std::string name() const override;

    index_t label;
};

struct br_table : structured_instr {
    br_table(std::vector<index_t> bs, index_t t);
    std::string name() const override;

    std::vector<index_t> branches;
    index_t default_;
};

struct call : structured_instr {
    call(index_t f);
    std::string name() const override;

    index_t func;
};

struct call_indirect : structured_instr {
    call_indirect(index_t tab, index_t type);
    std::string name() const override;

    index_t table_index;
    index_t type_index;
};

struct ret : structured_instr {
    ret();
    std::string name() const override;
};

} // namespace ligero::vm::wasm

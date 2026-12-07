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

#include <ligetron/core/managed_wire.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/vm/wasm/execution_context.hpp>
#include <ligetron/vm/wasm/plugin_interface.hpp>
#include <ligetron/vm/wasm/types.hpp>

#include <util/log.hpp>

namespace ligero::vm::wasm::plugins {

template <typename Engine>
struct bn254fr_plugin : public plugin_interface {
    using Field = typename Engine::field_type;
    using Self  = bn254fr_plugin<Engine>;
    typedef void (Self::*host_function_type)();

    static constexpr auto plugin_name = "bn254fr";

    bn254fr_plugin(Engine& eng) : engine_(eng) {
        // call_lookup_table_ = {
        //     {"bn254fr_alloc", &Self::bn254fr_alloc},
        //     {"bn254fr_free", &Self::bn254fr_free},

        //     {"bn254fr_set_u32", &Self::bn254fr_set_u32},
        //     {"bn254fr_set_u64", &Self::bn254fr_set_u64},
        //     {"bn254fr_set_bytes", &Self::bn254fr_set_bytes},
        //     {"bn254fr_set_str", &Self::bn254fr_set_str},

        //     {"bn254fr_get_u64", &Self::bn254fr_get_u64},
        //     {"bn254fr_to_bytes", &Self::bn254fr_to_bytes},

        //     {"bn254fr_copy", &Self::bn254fr_copy},
        //     {"bn254fr_print", &Self::bn254fr_print},

        //     {"bn254fr_assert_equal", &Self::bn254fr_assert_equal},
        //     {"bn254fr_assert_equal_u32", &Self::bn254fr_assert_equal_u32},
        //     {"bn254fr_assert_equal_u64", &Self::bn254fr_assert_equal_u64},
        //     {"bn254fr_assert_equal_bytes",
        //     &Self::bn254fr_assert_equal_bytes},
        //     {"bn254fr_assert_add", &Self::bn254fr_assert_add},
        //     {"bn254fr_assert_mul", &Self::bn254fr_assert_mul},
        //     {"bn254fr_assert_mulc", &Self::bn254fr_assert_mulc},

        //     {"bn254fr_to_bits_checked", &Self::bn254fr_to_bits_checked},
        //     {"bn254fr_from_bits_checked", &Self::bn254fr_from_bits_checked},

        //     {"bn254fr_addmod", &Self::bn254fr_addmod},
        //     {"bn254fr_submod", &Self::bn254fr_submod},
        //     {"bn254fr_mulmod", &Self::bn254fr_mulmod},
        //     {"bn254fr_divmod", &Self::bn254fr_divmod},
        //     {"bn254fr_invmod", &Self::bn254fr_invmod},
        //     {"bn254fr_negmod", &Self::bn254fr_negmod},
        //     {"bn254fr_powmod", &Self::bn254fr_powmod},
        //     {"bn254fr_idiv", &Self::bn254fr_idiv},
        //     {"bn254fr_irem", &Self::bn254fr_irem},

        //     {"bn254fr_eq", &Self::bn254fr_eq},
        //     {"bn254fr_lt", &Self::bn254fr_lt},
        //     {"bn254fr_lte", &Self::bn254fr_lte},
        //     {"bn254fr_gt", &Self::bn254fr_gt},
        //     {"bn254fr_gte", &Self::bn254fr_gte},
        //     {"bn254fr_eqz", &Self::bn254fr_eqz},

        //     {"bn254fr_land", &Self::bn254fr_land},
        //     {"bn254fr_lor", &Self::bn254fr_lor},

        //     {"bn254fr_band", &Self::bn254fr_band},
        //     {"bn254fr_bor", &Self::bn254fr_bor},
        //     {"bn254fr_bxor", &Self::bn254fr_bxor},
        //     {"bn254fr_bnot", &Self::bn254fr_bnot},

        //     {"bn254fr_to_bits", &Self::bn254fr_to_bits},
        //     {"bn254fr_from_bits", &Self::bn254fr_from_bits},

        //     {"bn254fr_shrmod", &Self::bn254fr_shrmod},
        //     {"bn254fr_shlmod", &Self::bn254fr_shlmod},
        // };
    }

    std::string_view name() const override { return plugin_name; }
    void initialize() override {}
    void destroy() override {}

    plugin_interface::handle_type get_handle(std::string_view name) override {
        return [this, name] {
            return std::invoke(call_lookup_table_[name], this);
        };
    }

protected:
    Engine& engine_;

    std::unordered_map<std::string_view, host_function_type> call_lookup_table_;
    std::unordered_map<address_t, host_function_type> call_cache_;
};

} // namespace ligero::vm::wasm::plugins

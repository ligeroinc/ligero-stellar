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

#include <boost/algorithm/hex.hpp>
#include <filesystem>
#include <fstream>

#include <ligetron/vm/wasm/execution_context.hpp>
#include <ligetron/vm/wasm/plugin_interface.hpp>
#include <ligetron/vm/wasm/types.hpp>

#include <util/log.hpp>

namespace ligero::vm::wasm::plugins {

using namespace std::string_literals;

template <typename Engine>
struct env_plugin : public plugin_interface {
    using Self         = env_plugin<Engine>;
    using func_type    = exec_result (Self::*)();
    using witness_type = typename Engine::witness_type;

    constexpr static auto module_name = "env";

    env_plugin(Engine& eng) : engine_(eng), ctx_(eng.context()) {
        call_lookup_table_ = {
            {"assert_zero", &Self::assert_zero},
            {"assert_one", &Self::assert_one},
            {"assert_equal", &Self::assert_equal},
            {"assert_constant", &Self::assert_constant},
            {"witness_cast_u32", &Self::witness_cast},
            {"witness_cast_u64", &Self::witness_cast},
            {"i32_private_const", &Self::i32_private_const},
            {"i64_private_const", &Self::i64_private_const},
            // { "print",             &Self::print              },
            {"print_str", &Self::print_str},
            {"dump_memory", &Self::dump_memory},
            {"file_size_get", &Self::file_size_get},
            {"file_get", &Self::file_get},
        };
    }

    std::string_view name() const override { return module_name; }
    void initialize() override {}
    void destroy() override {}

    host_module_function get_handle(std::string_view name) override {
        return [this, name] {
            return std::invoke(call_lookup_table_[name], this);
        };
    }

    // /* -------------------------------------------------- */

    exec_result assert_zero() {
        /*
            if (var.val() != 0) {
                LIGERO_LOG_ERROR
                    << std::format("Assertion failed: expect 0, got {}",
           var.val());
            }
        */
        auto s   = ctx_.stack_pop();
        auto wit = engine_.make_witness(std::move(s));
        engine_.backend().assert_const(wit, 0);

        return exec_ok{};
    }

    exec_result assert_one() {
        /*
            if (var.val() != 1) {
                LIGERO_LOG_ERROR
                    << std::format("Assertion failed: expect 1, got {}",
           var.val());
            }
        */
        auto s   = ctx_.stack_pop();
        auto wit = engine_.make_witness(std::move(s));
        engine_.backend().assert_const(wit, 1);

        return exec_ok{};
    }

    exec_result assert_equal() {
        auto sy = ctx_.stack_pop();
        auto sx = ctx_.stack_pop();

        auto wx = engine_.make_witness(std::move(sx));
        auto wy = engine_.make_witness(std::move(sy));

        assert(engine_.backend().get_value(wx) ==
               engine_.backend().get_value(wy));

        engine_.backend().assert_equal(wx, wy);

        return exec_ok{};
    }

    exec_result assert_constant() {
        auto s   = ctx_.stack_pop();
        auto wit = engine_.make_witness(std::move(s));
        engine_.backend().assert_const(wit, engine_.backend().get_value(wit));
        // ctx_.backend().assert_const(var, mpz_promote(var.val()));
        return exec_ok{};
    }

    exec_result witness_cast() {
        auto sx = ctx_.stack_pop();
        auto wx = engine_.make_witness(std::move(sx));
        ctx_.stack_push(wx);
        return exec_ok{};
    }

    exec_result print_str() {
        u32 len = ctx_.stack_pop().as_u32();
        u32 ptr = ctx_.stack_pop().as_u32();

        // address_t addr        = ctx_.module()->memaddrs[0];
        // memory_instance& memi = ctx_.store()->memorys[addr];
        // auto *mem = reinterpret_cast<const unsigned char
        // *>(memi.data.data());
        auto mem = ctx_.memory_data();
        // std::cout << "@print str: ";
        // std::cout << std::hex << std::setw(2) << std::setfill('0');
        for (size_t i = 0; i < len; i++) {
            std::cout << mem[ptr + i];
        }
        // std::cout << std::endl;
        return exec_ok{};
    }

    exec_result dump_memory() {
        u32 len = ctx_.stack_pop().as_u32();
        u32 ptr = ctx_.stack_pop().as_u32();

        ctx_.dump_memory(ptr, len);
        return exec_ok{};
    }

    exec_result file_size_get() {
        u64 name_ptr = ctx_.stack_pop().as_u64();

        // address_t addr        = ctx_.module()->memaddrs[0];
        // memory_instance& memi = ctx_.store()->memorys[addr];
        // auto *mem = reinterpret_cast<const char *>(memi.data.data());

        auto mem = ctx_.memory_data();
        std::filesystem::path p{reinterpret_cast<const char *>(mem.data()) +
                                name_ptr};
        u32 len = std::filesystem::file_size(p);
        // std::cout << "@file " << p << " size is " << len << std::endl;
        ctx_.stack_push(len);
        return exec_ok{};
    }

    exec_result file_get() {
        u64 name_ptr = ctx_.stack_pop().as_u64();
        u64 buf_ptr  = ctx_.stack_pop().as_u64();

        auto mem = ctx_.memory_data();
        char *ch = reinterpret_cast<char *>(mem.data());
        // address_t addr        = ctx_.module()->memaddrs[0];
        // memory_instance& memi = ctx_.store()->memorys[addr];
        // auto *mem             = reinterpret_cast<char *>(memi.data.data());

        std::filesystem::path p{ch + name_ptr};
        u32 len = std::filesystem::file_size(p);

        std::ifstream ifs(p, std::ios::binary);
        if (!ifs.read(ch + buf_ptr, len)) {
            throw wasm_trap("Cannot read file "s + p.string());
        }

        ctx_.stack_push(len);
        return exec_ok{};
    }

    exec_result i32_private_const() {
        u32 v  = ctx_.stack_pop().as_u32();
        auto x = engine_.backend().acquire_wire();
        x.set_u32(v);
        ctx_.stack_push(std::move(x));
        return exec_ok{};
    }

    exec_result i64_private_const() {
        u64 v  = ctx_.stack_pop().as_u64();
        auto x = engine_.backend().acquire_wire();
        x.set_u64(v);
        ctx_.stack_push(std::move(x));
        return exec_ok{};
    }

protected:
    Engine& engine_;
    execution_context& ctx_;
    std::unordered_map<std::string_view, func_type> call_lookup_table_;
};

} // namespace ligero::vm::wasm::plugins

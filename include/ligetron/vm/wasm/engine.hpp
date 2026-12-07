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
#include <ligetron/core/unpacked_wire.hpp>
#include <ligetron/core/wire.hpp>
#include <ligetron/core/wire_manager.hpp>
#include <ligetron/vm/wasm/execution_context.hpp>
#include <ligetron/vm/wasm/runtime_objects.hpp>
#include <ligetron/vm/wasm/stack_value.hpp>

namespace ligero::vm::wasm {

namespace {
template <class... Ts> struct overloaded : Ts... {
    using Ts::operator()...;
};
template <class... Ts> overloaded(Ts...) -> overloaded<Ts...>;
} // namespace

template <typename Backend>
struct engine {
    using backend_type = Backend;
    using witness_type = core::managed_wire;

    template <typename... Args>
    engine(Args&&...args) : ctx_(), backend_(std::forward<Args>(args)...) {}

    execution_context& context() noexcept { return ctx_; }
    const execution_context& context() const noexcept { return ctx_; }

    backend_type& backend() noexcept { return backend_; }
    const backend_type& backend() const noexcept { return backend_; }

    stack_value clone(const stack_value&);
    numeric_value make_numeric(stack_value v);
    core::managed_wire make_witness(stack_value v);
    core::unpacked_wire make_decomposed(stack_value v, size_t num_bits);

private:
    execution_context ctx_;
    backend_type backend_;
};

template <typename Backend>
stack_value engine<Backend>::clone(const stack_value& v) {
    return std::visit(overloaded{[*this](const core::managed_wire& wit) {
                                     return stack_value{backend_.eval(wit)};
                                 },
                                 [*this](const core::unpacked_wire& bits) {
                                     return stack_value{
                                         backend_.bit_compose(bits)};
                                 },
                                 [](const auto& x) { return stack_value{x}; }},
                      v.data());
}

template <typename Backend>
numeric_value engine<Backend>::make_numeric(stack_value v) {
    return std::visit(overloaded{[](numeric_value&& v) { return std::move(v); },
                                 [](core::managed_wire&& wit) {
                                     // std::cout << "Warning: coercing witness
                                     // value" << std::endl;
                                     return numeric_value{wit.get_u64()};
                                 },
                                 [&](core::unpacked_wire&& bits) mutable {
                                     // std::cout << "Warning: coercing witness
                                     // bit vector"
                                     // << std::endl;
                                     return numeric_value{
                                         backend_.bit_compose(bits).get_u64()};
                                 },
                                 [](auto&& x) -> numeric_value {
                                     throw wasm_trap("Unexpected stack value");
                                 }},
                      std::move(v.data()));
}

template <typename Backend>
core::managed_wire engine<Backend>::make_witness(stack_value v) {
    return std::visit(
        overloaded{[this](numeric_value&& v) {
                       auto x =
                           backend_.acquire_wire(core::wire_family::Witness);
                       backend_.set_value(x, v.as_u64());
                       return std::move(x);
                   },
                   [](witness_type&& wit) { return std::move(wit); },
                   [this](core::unpacked_wire&& bits) {
                       return backend_.bit_compose(bits);
                   },
                   [](auto&& x) -> witness_type {
                       throw wasm_trap("Unexpected stack value");
                   }},
        std::move(v.data()));
}

template <typename Backend>
core::unpacked_wire engine<Backend>::make_decomposed(stack_value v,
                                                     size_t num_bits) {
    return std::visit(
        overloaded{[&](numeric_value&& v) {
                       auto inst =
                           backend_.acquire_wire(core::wire_family::Instance);
                       backend_.set_value(inst, v.as_u64());
                       return backend_.bit_decompose(inst, num_bits);
                   },
                   [&](core::managed_wire&& wit) {
                       return backend_.bit_decompose(wit, num_bits);
                   },
                   [&](core::unpacked_wire&& bits) {
                       while (bits.size() > num_bits) {
                           bits.pop_msb();
                       }

                       while (bits.size() < num_bits) {
                           bits.push_msb(backend_.acquire_wire(bits.type()));
                       }
                       return std::move(bits);
                   },
                   [](auto&& x) -> core::unpacked_wire {
                       throw wasm_trap("Unexpected stack value");
                   }},
        std::move(v.data()));
}

} // namespace ligero::vm::wasm

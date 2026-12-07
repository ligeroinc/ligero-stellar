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

#include <variant>

#include <ligetron/core/managed_wire.hpp>
#include <ligetron/core/unpacked_wire.hpp>

#include <ligetron/vm/wasm/control_frame.hpp>
#include <ligetron/vm/wasm/numeric_value.hpp>
#include <ligetron/vm/wasm/types.hpp>

namespace ligero::vm::wasm {

struct stack_value {
    using value_type = std::variant<numeric_value,
                                    reference_t,
                                    core::managed_wire,
                                    core::unpacked_wire>;

    stack_value();

    template <std::integral T>
    stack_value(T v) : data_(numeric_value{v}) {}

    template <std::floating_point T>
    stack_value(T v) : data_(numeric_value(v)) {}

    stack_value(numeric_value);
    stack_value(reference_t);

    stack_value(core::managed_wire);
    stack_value(core::unpacked_wire);

    // explicit stack_value(label_t);
    // explicit stack_value(std::unique_ptr<frame>);

    const value_type& data() const;
    value_type& data();

    void destroy();

    bool is_val() const;
    bool is_ref() const;
    // bool is_label() const;
    // bool is_frame() const;
    bool is_witness() const;
    bool is_decomposed_bits() const;

    // --- Numeric Accessors ---
    numeric_value& as_numeric();
    const numeric_value& as_numeric() const;
    numeric_value *get_if_numeric();
    const numeric_value *get_if_numeric() const;

    // Proxies to numeric_value methods
    uint32_t as_u32() const;
    uint64_t as_u64() const;
    float as_f32() const;
    double as_f64() const;

    // --- Reference Accessors ---
    reference_t& as_ref();
    const reference_t& as_ref() const;
    reference_t *get_if_ref();
    const reference_t *get_if_ref() const;

    // --- Wire Accessors (formerly Witness) ---
    core::managed_wire& as_managed_wire();
    const core::managed_wire& as_managed_wire() const;
    core::managed_wire *get_if_managed_wire();
    const core::managed_wire *get_if_managed_wire() const;

    core::unpacked_wire& as_unpacked_wire();
    const core::unpacked_wire& as_unpacked_wire() const;
    core::unpacked_wire *get_if_unpacked_wire();
    const core::unpacked_wire *get_if_unpacked_wire() const;

    // --- Label Accessors ---
    // label_t& as_label();
    // const label_t& as_label() const;
    // label_t *get_if_label();
    // const label_t *get_if_label() const;

    // --- Frame Accessors (Unique Ptr handling) ---
    // frame& as_frame();
    // const frame& as_frame() const;
    // frame *get_if_frame();
    // const frame *get_if_frame() const;

    // --- Utilities ---
    std::string to_string() const;

private:
    value_type data_;
};

} // namespace ligero::vm::wasm

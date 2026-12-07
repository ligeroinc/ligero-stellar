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

#include <iterator>
#include <span>
#include <unordered_map>

#include <ligetron/vm/wasm/control_frame.hpp>
#include <ligetron/vm/wasm/plugin_interface.hpp>
#include <ligetron/vm/wasm/runtime_objects.hpp>
#include <ligetron/vm/wasm/stack_value.hpp>

#include <wabt/ir.h>

namespace ligero::vm::wasm {

struct execution_context {
    static constexpr size_t max_num_functions = 1000;

    execution_context();

    // Stack
    // --------------------------------------------------
    void stack_drop(uint32_t from_height, uint32_t to_height);
    void stack_drop_n_below(uint32_t n, uint32_t below = 0);

    void stack_push(stack_value);
    stack_value stack_pop();

    stack_value& stack_peek(int = -1);
    const stack_value& stack_peek(int = -1) const;

    size_t stack_height() const;

    // Frames
    // --------------------------------------------------
    size_t control_height() const;
    int32_t current_control_index() const noexcept;

    control_frame& control_peek(int32_t index);
    const control_frame& control_peek(int32_t idnex) const;

    control_frame& current_frame();
    const control_frame& current_frame() const;

    void push_block(uint32_t param, uint32_t arity);
    void push_loop(uint32_t param, uint32_t arity);
    void push_frame(module_instance *m, uint32_t param, uint32_t arity);
    void pop_control(control_kind);

    void unwind_current_frame();

    // Modules
    // --------------------------------------------------
    module_instance& current_module();
    const module_instance& current_module() const;

    template <typename... Args>
    void push_module(Args&&...args) {
        modules_.push_back(
            std::make_unique<module_instance>(std::forward<Args>(args)...));
    }

    void pop_module();

    // Store
    // --------------------------------------------------
    store_t& store() noexcept;
    const store_t& store() const noexcept;

    // Memory
    // --------------------------------------------------
    memory_instance& memory();
    const memory_instance& memory() const;

    std::span<uint8_t> memory_data();
    std::span<const uint8_t> memory_data() const;

    template <typename T>
    T memory_load(address_t byte_offset) {
        T storage;
        std::memcpy(&storage, memory_data().data() + byte_offset, sizeof(T));
        return storage;
    }

    template <typename T>
        requires std::is_trivially_copyable_v<T>
    void
    memory_store(address_t byte_offset, const T& val, size_t size = sizeof(T)) {
        std::memcpy(memory_data().data() + byte_offset, &val, size);
    }

    // Debug Helper
    // --------------------------------------------------
    void show_stack() const;
    void dump_memory(size_t start, size_t count) const;

    // Host Call
    // --------------------------------------------------
    void register_plugin(std::unique_ptr<plugin_interface> m);

private:
    using func_type = std::function<exec_result()>;

    store_t store_;
    std::vector<std::unique_ptr<module_instance>> modules_;
    std::vector<std::unique_ptr<plugin_interface>> host_modules_;

    int32_t current_frame_index_;
    std::vector<stack_value> stack_;
    std::vector<control_frame> control_;
};

} // namespace ligero::vm::wasm

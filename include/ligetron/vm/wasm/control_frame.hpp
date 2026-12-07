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
#include <string>

#include <ligetron/vm/wasm/opcode.hpp>

namespace ligero::vm::wasm {

struct module_instance;

enum class control_kind : uint8_t { any_block = 0, block, loop, func_call };

struct control_frame {
    control_frame(control_kind,
                  module_instance *m,
                  uint32_t current_frame,
                  uint32_t stack_height,
                  uint32_t arity);

    ~control_frame() = default;

    control_kind type() const noexcept;

    uint32_t entry_height() const noexcept;
    uint32_t arity() const noexcept;
    uint32_t saved_fp() const noexcept;

    module_instance *module() const noexcept;
    control_frame& module(module_instance *) noexcept;

    std::string to_string() const;

private:
    control_kind type_;
    uint32_t arity_;
    uint32_t bp_;
    uint32_t prev_fp_;
    module_instance *module_;
};

} // namespace ligero::vm::wasm

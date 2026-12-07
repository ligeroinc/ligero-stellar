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

#include <random>
#include <sys/uio.h>
#include <unordered_map>
#include <unordered_set>

#include <ligetron/vm/wasm/execution_context.hpp>
#include <ligetron/vm/wasm/plugin_interface.hpp>

extern char **environ;

namespace ligero::vm::wasm::plugins {

struct wasi_iovec {
    u32 ptr;
    u32 len;
};

struct wasip1_plugin : public plugin_interface {
    constexpr static auto module_name = "wasi_snapshot_preview1";

    using func_type = exec_result (wasip1_plugin::*)();

    wasip1_plugin(execution_context& ctx,
                  const std::vector<std::vector<u8>>& args,
                  const std::unordered_set<int>& private_indices);

    std::string_view name() const override;
    void initialize() override;
    void destroy() override;
    std::function<exec_result()> get_handle(std::string_view name) override;

    exec_result args_sizes_get();
    exec_result args_get();
    exec_result environ_sizes_get();
    exec_result environ_get();
    exec_result fd_read();
    exec_result fd_write();
    exec_result proc_exit();
    exec_result random_get();

protected:
    execution_context& ctx_;
    std::mt19937 rand_;
    std::vector<std::vector<u8>> args_;
    std::unordered_set<int> private_indices_;
    std::unordered_map<std::string_view, func_type> call_lookup_table_;
};

} // namespace ligero::vm::wasm::plugins

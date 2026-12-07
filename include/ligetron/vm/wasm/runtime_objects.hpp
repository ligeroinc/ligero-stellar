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

#include <cstring>
#include <iostream>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

#include <prelude.hpp>

#include <ligetron/vm/wasm/stack_value.hpp>
#include <ligetron/vm/wasm/transpiler.hpp>
#include <ligetron/vm/wasm/types.hpp>

#include <boost/icl/discrete_interval.hpp>
#include <boost/icl/interval_set.hpp>

namespace ligero::vm::wasm {

// Forward Declarations
struct function_instance;
struct table_instance;
struct memory_instance;
struct global_instance;
struct element_instance;
struct data_instance;

// Module Instance
struct module_instance {
    module_instance() = default;

    module_instance(const module_instance&) = default;
    module_instance(module_instance&&)      = default;

    module_instance& operator=(const module_instance&) = default;
    module_instance& operator=(module_instance&&)      = default;

    std::vector<function_kind> types;
    std::vector<address_t> funcaddrs;
    std::vector<address_t> tableaddrs;
    std::vector<address_t> memaddrs;
    std::vector<address_t> globaladdrs;
    std::vector<address_t> elemaddrs;
    std::vector<address_t> dataaddrs;
    std::unordered_map<std::string, u32> exports;
};

// Function Instance
struct function_instance {
    struct func_code {
        index_t type_index;
        std::vector<value_kind> local_types;
        std::vector<instr_ptr> body;
    };

    struct host_code {
        index_t type_index;
        std::vector<value_kind> local_types;
        std::string module, name;
        host_module_function func;
    };

    function_instance(function_kind k);
    function_instance(function_kind k, const module_instance *module);

    template <typename T>
    function_instance(name_t name,
                      function_kind k,
                      const module_instance *module,
                      T&& code)
        : name(name), kind(k), module(module), code(std::forward<T>(code)) {}

    name_t name;
    function_kind kind;
    const module_instance *module = nullptr;
    std::variant<func_code, host_code> code;
};

// Table Instance
struct table_instance {
    table_instance(table_kind k, const std::vector<reference_t>& e);

    table_kind kind;
    std::vector<reference_t> elem;
};

// Memory Instance
struct memory_instance {
    constexpr static size_t page_size = 65536; /* 64KB */

    memory_instance(memory_kind k, size_t mem_size);

    void mark_secret_closed(u32 begin, u32 end);
    void unmark_closed(u32 begin, u32 end);
    bool contains_secret(u32 begin, u32 end);
    bool contains_secret(u32 x);
    void memcpy_secrets(u32 dst, const u32 src, size_t count);

    memory_kind kind;
    std::vector<u8> data;
    boost::icl::interval_set<u32> secret_set_;
};

// Global Instance
struct global_instance {
    template <typename T>
    global_instance(value_kind k, const T& v) : kind(k), val(v) {}

    value_kind kind;
    numeric_value val;
};

// Element Instance
struct element_instance {
    element_instance(value_kind k, const std::vector<reference_t>& vec);

    value_kind kind;
    std::vector<reference_t> elem;
};

// Data Instance
struct data_instance {
    data_instance(const std::vector<u8>& d);
    std::vector<u8> data;
};

// Store
struct store_t {
    store_t() = default;

    std::vector<function_instance> functions;
    std::vector<table_instance> tables;
    std::vector<memory_instance> memorys;
    std::vector<global_instance> globals;
    std::vector<element_instance> elements;
    std::vector<data_instance> datas;

    template <typename T, typename... Args>
    index_t emplace_back(Args&&...args) {
        if constexpr (std::is_same_v<T, function_instance>) {
            size_t index = functions.size();
            functions.emplace_back(std::forward<Args>(args)...);
            return index;
        } else if constexpr (std::is_same_v<T, table_instance>) {
            size_t index = tables.size();
            tables.emplace_back(std::forward<Args>(args)...);
            return index;
        } else if constexpr (std::is_same_v<T, memory_instance>) {
            size_t index = memorys.size();
            memorys.emplace_back(std::forward<Args>(args)...);
            return index;
        } else if constexpr (std::is_same_v<T, global_instance>) {
            size_t index = globals.size();
            globals.emplace_back(std::forward<Args>(args)...);
            return index;
        } else if constexpr (std::is_same_v<T, element_instance>) {
            size_t index = elements.size();
            elements.emplace_back(std::forward<Args>(args)...);
            return index;
        } else if constexpr (std::is_same_v<T, data_instance>) {
            size_t index = datas.size();
            datas.emplace_back(std::forward<Args>(args)...);
            return index;
        } else {
            []<bool flag = false> {
                static_assert(flag, "Unexpected instance type");
            }();
            return 0;
        }
    }
};

// Allocation Helpers
index_t allocate_function(store_t& store,
                          const module_instance *inst,
                          const wabt::Func& func,
                          bool is_imported        = false,
                          std::string module_name = "",
                          std::string field_name  = "");

index_t allocate_table(store_t& store,
                       const wabt::Table& table,
                       reference_t init_val = std::nullopt);

index_t allocate_memory(store_t& store, const wabt::Memory& memory);

// Instantiation Template Logic
template <typename Interpreter>
module_instance
instantiate(Interpreter& interp, store_t& store, const wabt::Module& module) {
    module_instance minst_init;

    auto& exec_ctx = interp.context();

    // Preallocate types
    std::vector<function_kind> func_kinds;
    for (const auto *tp : module.types) {
        std::vector<value_kind> param, result;
        if (auto *p = dynamic_cast<const wabt::FuncType *>(tp)) {
            const wabt::FuncSignature& sig = p->sig;
            for (const auto& t : sig.param_types)
                param.push_back(transpile_wabt_type(t));
            for (const auto& t : sig.result_types)
                result.push_back(transpile_wabt_type(t));
        } else {
            std::cerr << "Expect Function type" << std::endl;
            std::abort();
        }
        func_kinds.emplace_back(std::move(param), std::move(result));
    }

    minst_init.types = func_kinds;

    // Preallocate functions
    std::vector<address_t> func_addrs;

    {
        std::unordered_map<index_t, std::pair<std::string, std::string>>
            imported_functions;

        for (index_t i = 0; i < module.imports.size(); i++) {
            const auto *imp = module.imports[i];
            if (auto *p = dynamic_cast<const wabt::FuncImport *>(imp)) {
                imported_functions.emplace(
                    std::piecewise_construct,
                    std::forward_as_tuple(i),
                    std::forward_as_tuple(imp->module_name, imp->field_name));
            }
        }

        for (index_t i = 0; i < module.funcs.size(); i++) {
            const auto *p = module.funcs[i];
            if (imported_functions.contains(i)) {
                const auto& [m, f] = imported_functions[i];
                index_t fi = allocate_function(store, nullptr, *p, true, m, f);
                func_addrs.push_back(fi);
            } else {
                index_t fi = allocate_function(store, nullptr, *p);
                func_addrs.push_back(fi);
            }
        }
    }

    minst_init.funcaddrs = func_addrs;

    // Create init frame
    exec_ctx.push_frame(&minst_init, 0, 0);

    // exe.context().set_current_frame(frame_init.get());
    // exe.context().stack_push(std::move(frame_init));

    // Initialize globals
    std::vector<address_t> global_addrs;
    for (const auto *p : module.globals) {
        auto init_expr = transpile(p->init_expr.begin(), p->init_expr.end());
        for (const auto& expr : init_expr) {
            interp.run(expr);
        }

        value_kind type = transpile_wabt_type(p->type);

        if (type == value_kind::i32) {
            u32 val = exec_ctx.stack_pop().as_u32();
            global_addrs.push_back(
                store.emplace_back<global_instance>(type, val));
        } else if (type == value_kind::i64) {
            u64 val = exec_ctx.stack_pop().as_u64();
            global_addrs.push_back(
                store.emplace_back<global_instance>(type, val));
        } else {
            throw wasm_trap("Unexpected global value type");
        }
    }

    // Instantiate Elements
    std::vector<address_t> element_addrs;
    for (const auto *p : module.elem_segments) {
        std::vector<reference_t> elems;
        for (const auto& exprs : p->elem_exprs) {
            auto v = transpile(exprs.begin(), exprs.end());
            for (const auto& expr : v) {
                interp.run(expr);
            }
            reference_t ref = exec_ctx.stack_pop().as_ref();
            elems.push_back(std::move(ref));
        }
        element_addrs.push_back(store.emplace_back<element_instance>(
            transpile_wabt_type(p->elem_type), std::move(elems)));
    }

    // Pop init frame
    exec_ctx.pop_control(control_kind::func_call);
    // exec_ctx.stack_pop();

    // Allocate and instantiate
    module_instance minst;
    minst.types       = func_kinds;
    minst.funcaddrs   = func_addrs;
    minst.globaladdrs = global_addrs;
    minst.elemaddrs   = element_addrs;

    // Allocate tables
    for (const auto *p : module.tables) {
        minst.tableaddrs.push_back(allocate_table(store, *p));
    }

    // Allocate memory
    for (const auto *p : module.memories) {
        minst.memaddrs.push_back(allocate_memory(store, *p));
    }

    // Push another auxiliary frame
    exec_ctx.push_frame(&minst, 0, 0);
    // auto frame_aux    = exec_ctx.make_frame();
    // frame_aux->module = &minst;

    // exec_ctx.set_current_frame(frame_aux.get());
    // exec_ctx.stack_push(std::move(frame_aux));

    // Instantiate element segment
    for (u32 i = 0; i < module.elem_segments.size(); i++) {
        const auto *p = module.elem_segments[i];
        if (p->kind == wabt::SegmentKind::Active) {
            u32 n  = p->elem_exprs.size();
            auto v = transpile(p->offset.begin(), p->offset.end());
            for (const auto& expr : v) {
                interp.run(expr);
            }
            exec_ctx.stack_push(stack_value{0u});
            exec_ctx.stack_push(stack_value{n});
            interp.run(opcode(opcode::table_init, p->table_var.index(), i));
        } else {
            interp.run(opcode(opcode::elem_drop, i));
        }
    }

    // Instantiate and allocate Datas
    for (const auto *p : module.data_segments) {
        u32 i = store.emplace_back<data_instance>(p->data);
        minst.dataaddrs.push_back(i);

        if (p->kind == wabt::SegmentKind::Active) {
            assert(p->memory_var.index() == 0);
            u32 n  = p->data.size();
            auto v = transpile(p->offset.begin(), p->offset.end());
            for (const auto& expr : v) {
                interp.run(expr);
            }
            exec_ctx.stack_push(stack_value{0u});
            exec_ctx.stack_push(stack_value{n});

            interp.run(opcode(opcode::memory_init, i));
            interp.run(opcode(opcode::data_drop, i));
        }
    }

    // Pop auxiliary frame
    exec_ctx.pop_control(control_kind::func_call);
    // exec_ctx.stack_pop();

    for (const auto *p : module.exports) {
        if (p->name == "_start") {
            minst.exports["_start"] = p->var.index();
        }
    }

    return minst;
}

} // namespace ligero::vm::wasm

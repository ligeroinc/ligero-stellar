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

#include <bit>
#include <exception>
#include <limits>
#include <tuple>

#include <ligetron/vm/wasm/execution_context.hpp>
#include <ligetron/vm/wasm/interpreter_impl.hpp>
#include <util/log.hpp>

#include <prelude.hpp>

namespace ligero::vm::wasm {

template <typename Engine>
struct interpreter : opcode_interpreter<Engine> {
    interpreter(Engine& engine)
        : opcode_interpreter<Engine>(engine), engine_(engine),
          ctx_(engine.context()) {}

    execution_context& context() { return ctx_; }
    const execution_context& context() const { return ctx_; }

    void call_main(std::string main_name = "_start") {
        auto result = run(call{ctx_.current_module().exports[main_name]});

        if (result.is_exit()) {
            std::cout << "Exit with code " << result.exit_code() << std::endl;
        }
    }

    exec_result run(opcode op) {
        // std::cout << opcode::to_string(op.tag) << std::endl;
        auto fn = opcode_interpreter<Engine>::opcode_dispatch_table[op.tag];
        this->increase_opcode_count(op);
        return (this->*fn)(op);
    }

    exec_result run(const instr_ptr& ptr) { return run(*ptr); }

    exec_result run(const structured_instr& ins) {
        // std::cout << ins.name() << std::endl;
        switch (ins.kind) {
        case structured_instr::basic_block:
            return run_basic_block(static_cast<const basic_block&>(ins));
        case structured_instr::scoped_block:
            return run_scoped_block(static_cast<const scoped_block&>(ins));
        case structured_instr::loop:
            return run_loop(static_cast<const loop&>(ins));
        case structured_instr::if_then_else:
            return run_if_then_else(static_cast<const if_then_else&>(ins));
        case structured_instr::br:
            return run_br(static_cast<const br&>(ins));
        case structured_instr::br_if:
            return run_br_if(static_cast<const br_if&>(ins));
        case structured_instr::br_table:
            return run_br_table(static_cast<const br_table&>(ins));
        case structured_instr::call:
            return run_call(static_cast<const call&>(ins));
        case structured_instr::call_indirect:
            return run_call_indirect(static_cast<const call_indirect&>(ins));
        case structured_instr::ret:
            return run_return(static_cast<const ret&>(ins));
        default:
            std::cout << "Unexpected structured block" << std::endl;
            std::abort();
        }
    }

    exec_result run_basic_block(const basic_block& block) {
        // std::cout << "basic block begin: " << ctx_.stack_height() <<
        // std::endl;
        for (const auto& op : block.body) {
            run(op);
        }
        // std::cout << "basic block end: " << ctx_.stack_height() << std::endl;
        return exec_ok();
    }

    exec_result run_scoped_block(const scoped_block& block) {
        /* Entering block with Label L */
        u32 m = 0, n = 0;
        std::visit(prelude::overloaded{[&](index_t i) {
                                           const auto& type =
                                               ctx_.current_module().types[i];
                                           m = type.params.size();
                                           n = type.returns.size();
                                       },
                                       [&m, &n](const block_kind& k) {
                                           m = k.params.size();
                                           n = k.returns.size();
                                       }},
                   block.type);

        // std::cout << std::format("[Debug] Entering Block with m={}, n={}", m,
        // n)
        //           << std::endl;

        // ctx_.block_entry(m, n);
        ctx_.push_block(m, n);

        const uint32_t begin_height = ctx_.stack_height();
        for (const instr_ptr& instr : block.body) {
            auto ret = run(*instr);

            if (!ret.ok()) {
                ret.unwind();
                return ret;
            }
        }

        /* Exiting block with Label L if no jump happended */
        // std::cout << std::format("[Debug] Exiting Block with m={}, n={}", m,
        // n)
        //           << std::endl;

        const uint32_t end_height = ctx_.stack_height();
        // assert(begin_height == end_height - n);

        ctx_.pop_control(control_kind::block);
        // ctx_.drop_n_below(1, n);

        return exec_ok();
    }

    exec_result run_loop(const loop& block) {
        /* Entering block with Label L */
        u32 m = 0, n = 0;
        std::visit(prelude::overloaded{[&](index_t i) {
                                           const auto& type =
                                               ctx_.current_module().types[i];
                                           m = type.params.size();
                                           n = type.returns.size();
                                       },
                                       [&m, &n](const block_kind& k) {
                                           m = k.params.size();
                                           n = k.returns.size();
                                       }},
                   block.type);

    loop_start:
        const uint32_t sh1   = ctx_.stack_height();
        const uint32_t ctrl1 = ctx_.control_height();

        // std::cout << std::format("[Debug] Entering Loop with m={}, n={}", m,
        // n)
        //           << std::endl;

        /** Remember to enter the block each time we enter the loop */
        ctx_.push_loop(m, n);
        // ctx_.block_entry(m, m);

        for (const auto& instr : block.body) {
            auto ret = run(*instr);

            if (!ret.ok()) {
                if (bool should_jump = ret.unwind()) {
                    assert(ctx_.control_height() == ctrl1);

                    const uint32_t sh2 = ctx_.stack_height();
                    assert(sh1 + n == sh2 + m);
                    goto loop_start;
                } else {
                    return ret;
                }
            }
        }

        /* Exiting block with Label L if no jump happended */
        const uint32_t sh2 = ctx_.stack_height();
        assert(sh1 + n == sh2);
        // std::cout << std::format("[Debug] Exiting Loop with m={}, n={}", m,
        // n)
        //           << std::endl;

        ctx_.pop_control(control_kind::loop);
        // ctx_.drop_n_below(1, n);

        return exec_ok();
    }

    exec_result run_if_then_else(const if_then_else& branch) {
        u32 m = 0, n = 0;
        std::visit(prelude::overloaded{[&](index_t i) {
                                           const auto& type =
                                               ctx_.current_module().types[i];
                                           m = type.params.size();
                                           n = type.returns.size();
                                       },
                                       [&m, &n](const block_kind& k) {
                                           m = k.params.size();
                                           n = k.returns.size();
                                       }},
                   branch.type);

        auto tmp = ctx_.stack_pop();

        u32 c = engine_.make_numeric(std::move(tmp)).as_u32();

        // std::cout << std::format("[Debug] Entering if-then-else with m={},
        // n={}", m, n)
        //           << std::endl;

        const uint32_t begin_height = ctx_.stack_height();
        ctx_.push_block(m, n);
        // ctx_.block_entry(m, n);

        auto& ins_vec = c ? branch.then_body : branch.else_body;

        for (const instr_ptr& instr : ins_vec) {
            auto ret = run(*instr);

            if (!ret.ok()) {
                ret.unwind();
                return ret;
            }
        }

        // std::cout << std::format("[Debug] Exiting if-then-else with m={},
        // n={}", m, n)
        //           << std::endl;

        const uint32_t end_height = ctx_.stack_height();
        assert(begin_height + n == end_height);
        ctx_.pop_control(control_kind::block);
        // ctx_.drop_n_below(1, n);
        return exec_ok();
    }

    exec_result run_br(const br& b) {
        const int l = b.label;

        /* Find L-th label */
        size_t index = ctx_.current_control_index() - l;
        auto& label  = ctx_.control_peek(index);
        // auto& label        = ctx_.control_top()[l];
        const size_t entry = label.entry_height();
        const size_t n     = label.arity();

        // auto it = prelude::find_if_n(
        //     ctx_.stack_top(), ctx_.stack_bottom(), l + 1, [](const auto& v) {
        //         return std::holds_alternative<label_t>(v.data());
        //     });
        // assert(it != ctx_.stack_bottom());
        // size_t distance = std::distance(ctx_.stack_top(), it);

        /* Pop unused stack values */
        // const size_t n = it->as_label().arity;

        ctx_.stack_drop(entry, ctx_.stack_height() - n);

        for (size_t i = 0; i < l + 1; i++) {
            ctx_.pop_control(control_kind::any_block);
        }

        // ctx_.drop_n_below(distance - n + 1, n);

        return exec_jump(l);
    }

    exec_result run_br_if(const br_if& b) {
        auto v = ctx_.stack_pop();

        u32 cond = engine_.make_numeric(std::move(v)).as_u32();
        if (cond) {
            return run(br{b.label});
        }
        return exec_ok();
    }

    exec_result run_br_table(const br_table& b) {
        auto v = ctx_.stack_pop();

        u32 i = engine_.make_numeric(std::move(v)).as_u32();
        if (i < b.branches.size()) {
            return run(br{b.branches[i]});
        } else {
            return run(br{b.default_});
        }
        return exec_ok();
    }

    exec_result run_return(const ret& r) {
        // std::cout << "Ret" << std::endl;

        const auto& f                = ctx_.current_frame();
        const uint32_t target_height = f.entry_height() + f.arity();

        ctx_.unwind_current_frame();

        assert(ctx_.stack_height() == target_height);

        // const size_t height = ctx_.current_frame().entry_height();
        // const size_t arity  = ctx_.current_frame().arity();
        // auto top = stack_.rbegin() + arity;
        // auto it = top;

        // auto frm = std::find_if(ctx_.stack_top(),
        //                         ctx_.stack_bottom(),
        //                         [](const auto& v) { return v.is_frame(); });
        // assert(frm != ctx_.stack_bottom());
        // size_t distance = std::distance(ctx_.stack_top(), frm);

        // ctx_.drop_n_below(distance - arity + 1, arity);

        return exec_return();
    }

    exec_result run_call(const call& c) {
        address_t addr                = ctx_.current_module().funcaddrs[c.func];
        const function_instance& func = ctx_.store().functions[addr];

        u32 params = func.kind.params.size();
        u32 arity  = func.kind.returns.size();

        // const auto& param_kinds = func.kind.params;

        /* Invoke the function (native function) */
        /* -------------------------------------------------- */
        if (auto *pcode =
                std::get_if<function_instance::func_code>(&func.code)) {
            // /* Push arguments */
            // /* -------------------------------------------------- */
            // std::vector<stack_value> arguments;
            // for (size_t i = 0; i < params; i++) {
            //     arguments.emplace_back(ctx_.stack_pop());
            // }
            // std::reverse(arguments.begin(), arguments.end());

            const uint32_t begin_height = ctx_.stack_height();

            // std::cout << "local size: " << pcode->local_types.size()
            //           << std::endl;

            auto& minst = ctx_.current_module();
            ctx_.push_frame(&minst, params, arity);

            // Extra local variables besides the arguments
            for (const value_kind& type : pcode->local_types) {
                switch (type) {
                case value_kind::i32:
                    ctx_.stack_push(stack_value{0u});
                    break;
                case value_kind::i64:
                    ctx_.stack_push(stack_value{0ull});
                    break;
                case value_kind::f32:
                    ctx_.stack_push(stack_value{0.0f});
                    break;
                case value_kind::f64:
                    ctx_.stack_push(stack_value{0.0});
                    break;
                default:
                    std::cout << "Unsupported local type" << std::endl;
                    std::abort();
                }
            }

            for (const auto& instr : pcode->body) {
                auto ret = run(*instr);

                if (ret.is_return()) {
                    // std::cout << std::format("[Debug] Return from {} with
                    // return", addr)
                    //           << std::endl;
                    return exec_ok();
                } else if (ret.is_exit()) {
                    // Unwind stack
                    ctx_.unwind_current_frame();

                    const uint32_t end_height = ctx_.stack_height();
                    assert(begin_height + arity == end_height + params);

                    return ret;
                }
            }

            // ctx_.show_stack();

            // Clean up if no jump happend during call
            ctx_.unwind_current_frame();
            // ctx_.drop_n_below(1, arity);

            const uint32_t end_height = ctx_.stack_height();

            // std::cout << std::format("[Debug] Return from {}, height={}",
            //                          addr,
            //                          end_height)
            //           << std::endl;

            assert(begin_height + arity == end_height + params);
        }
        /* Invoke host calls (handle arguments internally)    */
        /* -------------------------------------------------- */
        else {
            const auto& hostc =
                std::get<function_instance::host_code>(func.code);
            // std::cout << "calling " << hostc.module << ", " << hostc.name
            //           << std::endl;

            const uint32_t begin_height = ctx_.stack_height();
            auto result                 = hostc.func();
            const uint32_t end_height   = ctx_.stack_height();

            // std::cout << "returning " << hostc.module << ", " << hostc.name
            //           << std::endl;
            assert(begin_height + arity == end_height + params);
            return result;
        }

        // std::cout << "<call[" << addr << "].exit>" << std::endl;
        return exec_ok();
    }

    exec_result run_call_indirect(const call_indirect& ins) {
        address_t ta        = ctx_.current_module().tableaddrs[ins.table_index];
        table_instance& tab = ctx_.store().tables[ta];

        u32 i = ctx_.stack_pop().as_u32();
        if (i >= tab.elem.size()) {
            throw wasm_trap("call_indirect: index out of bound");
        }

        reference_t r = tab.elem[i];
        if (!r) {
            std::cout << "table " << ta << "[" << i << "]";
            for (auto& ref : tab.elem) {
                if (ref)
                    std::cout << *ref << " ";
                else
                    std::cout << 0 << " ";
            }
            std::cout << std::endl;
            throw wasm_trap("call_indirect: null pointer");
        }

        // TODO: check type match
        return run(call{*r});
    }

private:
    Engine& engine_;
    execution_context& ctx_;
};

} // namespace ligero::vm::wasm

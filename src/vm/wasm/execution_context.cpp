#include "ligetron/vm/wasm/plugin_interface.hpp"
#include <iomanip>
#include <iostream>

#include <ligetron/vm/wasm/execution_context.hpp>

namespace ligero::vm::wasm {

execution_context::execution_context()
    : store_(), modules_(), host_modules_(), current_frame_index_(-1), stack_(),
      control_() {}

void execution_context::stack_drop(uint32_t from_height, uint32_t to_height) {
    assert(from_height <= to_height);

    // Make sure the order is from top to bottom
    for (int i = to_height - 1; i >= static_cast<int>(from_height); --i) {
        stack_[i].destroy();
    }

    stack_.erase(stack_.begin() + from_height, stack_.begin() + to_height);
}

void execution_context::stack_drop_n_below(uint32_t n, uint32_t below) {
    auto it    = stack_.rbegin() + below;
    auto begin = (it + n).base();
    auto end   = it.base();

    for (auto iter = begin; iter != end; ++iter) {
        iter->destroy();
    }

    stack_.erase((it + n).base(), it.base());
}

void execution_context::stack_push(stack_value v) {
    stack_.push_back(std::move(v));
}

stack_value execution_context::stack_pop() {
    assert(!stack_.empty());
    stack_value v = std::move(stack_.back());
    stack_.pop_back();
    return std::move(v);
}

stack_value& execution_context::stack_peek(int offset) {
    assert(!stack_.empty());
    if (offset < 0) {
        int32_t index = stack_height() + offset;
        assert(index >= 0 && index < stack_height());
        return stack_[index];
    } else {
        assert(offset < stack_height());
        return stack_[offset];
    }
}

const stack_value& execution_context::stack_peek(int offset) const {
    assert(!stack_.empty());
    if (offset < 0) {
        int32_t index = stack_height() + offset;
        assert(index >= 0 && index < stack_height());
        return stack_[index];
    } else {
        assert(offset < stack_height());
        return stack_[offset];
    }
}

size_t execution_context::stack_height() const { return stack_.size(); }

// Frame
// --------------------------------------------------
size_t execution_context::control_height() const { return control_.size(); }

int32_t execution_context::current_control_index() const noexcept {
    return static_cast<int32_t>(control_.size()) - 1;
}

control_frame& execution_context::control_peek(int32_t index) {
    return control_[index];
}

const control_frame& execution_context::control_peek(int32_t index) const {
    return control_[index];
}

control_frame& execution_context::current_frame() {
    assert(current_frame_index_ < control_.size());
    assert(control_[current_frame_index_].type() == control_kind::func_call);
    return control_[current_frame_index_];
}

const control_frame& execution_context::current_frame() const {
    assert(current_frame_index_ < control_.size());
    assert(control_[current_frame_index_].type() == control_kind::func_call);
    return control_[current_frame_index_];
}

void execution_context::push_block(uint32_t param, uint32_t arity) {
    control_.emplace_back(control_kind::block,
                          nullptr,
                          current_frame_index_,
                          stack_height() - param,
                          arity);
}

void execution_context::push_loop(uint32_t param, uint32_t arity) {
    control_.emplace_back(control_kind::loop,
                          nullptr,
                          current_frame_index_,
                          stack_height() - param,
                          arity);
}

void execution_context::push_frame(module_instance *m,
                                   uint32_t param,
                                   uint32_t arity) {
    uint32_t curr_height = control_height();
    int bp = static_cast<int>(stack_height()) - static_cast<int>(param);
    assert(bp >= 0 && bp <= stack_height());
    control_.emplace_back(
        control_kind::func_call, m, current_frame_index_, bp, arity);
    current_frame_index_ = curr_height;
}

void execution_context::pop_control(control_kind k) {
    assert(!control_.empty());

    control_kind type = control_.back().type();
    if (k != type) {
        if (k != control_kind::any_block) {
            throw std::runtime_error("Unexpected control type");
        }
    }

    if (control_.back().type() == control_kind::func_call) {
        current_frame_index_ = control_.back().saved_fp();
        assert(current_frame_index_ == -1 ||
               control_[current_frame_index_].type() ==
                   control_kind::func_call);
    }
    control_.pop_back();
}

void execution_context::unwind_current_frame() {
    const size_t height = current_frame().entry_height();
    const size_t arity  = current_frame().arity();

    stack_drop(height, stack_height() - arity);

    const int fp = current_frame_index_ + 1;
    while (control_height() > fp) {
        pop_control(control_kind::any_block);
    }

    pop_control(control_kind::func_call);
}

module_instance& execution_context::current_module() {
    if (current_frame_index_ == -1) {
        // There's no frame available, use latest module available
        assert(!modules_.empty());
        return *modules_.back();
    } else {
        return *current_frame().module();
    }
}

const module_instance& execution_context::current_module() const {
    if (current_frame_index_ == -1) {
        // There's no frame available, use latest module available
        assert(!modules_.empty());
        return *modules_.back();
    } else {
        return *current_frame().module();
    }
}

void execution_context::pop_module() { modules_.pop_back(); }

store_t& execution_context::store() noexcept { return store_; }

const store_t& execution_context::store() const noexcept { return store_; }

memory_instance& execution_context::memory() {
    auto mem_addr = current_module().memaddrs[0];
    return store_.memorys[mem_addr];
}

const memory_instance& execution_context::memory() const {
    auto mem_addr = current_module().memaddrs[0];
    return store_.memorys[mem_addr];
}

std::span<uint8_t> execution_context::memory_data() { return memory().data; }

std::span<const uint8_t> execution_context::memory_data() const {
    return memory().data;
}

void execution_context::show_stack() const {
    std::cout << std::format("--- control({}): ---", control_.size())
              << std::endl;
    for (const auto& c : control_) {
        std::cout << c.to_string() << std::endl;
    }
    std::cout << std::endl << std::endl;

    std::cout << std::format("--- stack({}): ---", stack_.size()) << std::endl;
    for (size_t i = 0; i < stack_.size(); i++) {
        std::cout << std::setw(2) << i << ": " << stack_[i].to_string()
                  << std::endl;
    }
    std::cout << std::endl << "--------------------" << std::endl;
}

// void execution_context::show_locals() const {
//     auto& frame = current_frame();
//     std::cout << "locals: ";
//     for (size_t i = frame.entry_height(); i < frame.local_count(); i++) {
//         std::cout << stack_[i].to_string() << " ";
//     }
//     std::cout << std::endl;
// }

void execution_context::dump_memory(size_t start, size_t count) const {
    auto data = memory_data();

    const size_t bytes_per_row = 16;
    for (size_t i = start; i < start + count; i += bytes_per_row) {
        std::cout << std::setw(8) << std::setfill('0') << std::hex << i << "  ";
        for (size_t j = 0; j < bytes_per_row && i + j < data.size(); ++j) {
            std::cout << std::setw(2) << std::setfill('0') << std::hex
                      << static_cast<int>(data[i + j]) << ' ';
        }
        std::cout << '\n';
    }
    std::cout << std::dec; // restore decimal output
}

// Host Call
// --------------------------------------------------
void execution_context::register_plugin(std::unique_ptr<plugin_interface> m) {
    m->initialize();

    std::string m_name{m->name()};
    // TODO: Optimize to avoid redundant lookup
    for (address_t i : current_module().funcaddrs) {
        function_instance& func = store_.functions[i];

        if (auto *p = std::get_if<function_instance::host_code>(&func.code)) {
            if (p->module == m_name) {
                p->func = m->get_handle(p->name);
            }
        }
    }

    host_modules_.push_back(std::move(m));
}

// exec_result execution_context::call_host(address_t addr) {
//     // std::cout << "call: " << addr << std::endl;

//     return host_funcs_[addr]();
//     // if (!module_map_.contains(module_name)) {
//     //     std::cerr << std::format("ERROR: Could not load module {},
//     //     aborting!",
//     //                              module_name)
//     //               << std::endl;
//     //     return exec_exit{.exit_code = -1};
//     // }
//     // return module_map_[module_name]->call_host(addr, func);
// }

} // namespace ligero::vm::wasm

#include <format>

#include <ligetron/vm/wasm/control_frame.hpp>
#include <ligetron/vm/wasm/stack_value.hpp>

namespace ligero::vm::wasm {

control_frame::control_frame(control_kind k,
                             module_instance *m,
                             uint32_t prev_fp,
                             uint32_t stack_height,
                             uint32_t arity)
    : type_(k), module_(m), prev_fp_(prev_fp), bp_(stack_height),
      arity_(arity) {}

control_kind control_frame::type() const noexcept { return type_; }

uint32_t control_frame::entry_height() const noexcept { return bp_; }
uint32_t control_frame::arity() const noexcept { return arity_; }
uint32_t control_frame::saved_fp() const noexcept { return prev_fp_; }

module_instance *control_frame::module() const noexcept { return module_; }

control_frame& control_frame::module(module_instance *m) noexcept {
    module_ = m;
    return *this;
}

std::string control_frame::to_string() const {
    if (module_ == nullptr) {
        switch (type_) {
        case control_kind::block: {
            return std::format("<block, base={}, arity={}>", bp_, arity_);
        }
        case control_kind::loop: {
            return std::format("<loop, base={}, arity={}>", bp_, arity_);
        }
        default:
            return "<unknown label>";
        }

    } else {
        return std::format("<frame {}, base={}, arity={}, "
                           "prev_fp={}, module={}>",
                           static_cast<const void *>(this),
                           bp_,
                           arity_,
                           prev_fp_,
                           static_cast<const void *>(module_));
    }
}

} // namespace ligero::vm::wasm

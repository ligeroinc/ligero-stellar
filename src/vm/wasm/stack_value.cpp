#include <format>
#include <sstream>

#include <ligetron/core/managed_wire.hpp>
#include <ligetron/core/unpacked_wire.hpp>
#include <ligetron/vm/wasm/numeric_value.hpp>
#include <ligetron/vm/wasm/stack_value.hpp>

namespace ligero::vm::wasm {

// Helper for std::visit
namespace {
template <class... Ts> struct overloaded : Ts... {
    using Ts::operator()...;
};
template <class... Ts> overloaded(Ts...) -> overloaded<Ts...>;
} // namespace

// --- Constructors ---

stack_value::stack_value() : data_(numeric_value{0}) {}

stack_value::stack_value(numeric_value v) : data_(std::move(v)) {}
stack_value::stack_value(reference_t v) : data_(std::move(v)) {}
stack_value::stack_value(core::managed_wire v) : data_(std::move(v)) {}
stack_value::stack_value(core::unpacked_wire v) : data_(std::move(v)) {}
// stack_value::stack_value(label_t v) : data_(std::move(v)) {}
// stack_value::stack_value(std::unique_ptr<frame> v) : data_(std::move(v)) {}

const typename stack_value::value_type& stack_value::data() const {
    return data_;
}

typename stack_value::value_type& stack_value::data() { return data_; }

void stack_value::destroy() {
    std::visit(overloaded{[](numeric_value& n) { n = 0u; },
                          [](core::managed_wire& w) { w.destroy(); },
                          [](core::unpacked_wire& bits) { bits.destroy(); },
                          [](auto&) { /* do nothing */ }},
               data_);
}

bool stack_value::is_val() const {
    return std::holds_alternative<numeric_value>(data_);
}

bool stack_value::is_ref() const {
    return std::holds_alternative<reference_t>(data_);
}

// bool stack_value::is_label() const {
//     return std::holds_alternative<label_t>(data_);
// }

// bool stack_value::is_frame() const {
//     return std::holds_alternative<std::unique_ptr<frame>>(data_);
// }

bool stack_value::is_witness() const {
    return std::holds_alternative<core::managed_wire>(data_);
}

bool stack_value::is_decomposed_bits() const {
    return std::holds_alternative<core::unpacked_wire>(data_);
}

// --- Numeric Accessors ---

numeric_value& stack_value::as_numeric() {
    return std::get<numeric_value>(data_);
}
const numeric_value& stack_value::as_numeric() const {
    return std::get<numeric_value>(data_);
}

numeric_value *stack_value::get_if_numeric() {
    return std::get_if<numeric_value>(&data_);
}
const numeric_value *stack_value::get_if_numeric() const {
    return std::get_if<numeric_value>(&data_);
}

uint32_t stack_value::as_u32() const { return as_numeric().as_u32(); }
uint64_t stack_value::as_u64() const { return as_numeric().as_u64(); }
float stack_value::as_f32() const { return as_numeric().as_f32(); }
double stack_value::as_f64() const { return as_numeric().as_f64(); }

// --- Reference Accessors ---

reference_t& stack_value::as_ref() { return std::get<reference_t>(data_); }
const reference_t& stack_value::as_ref() const {
    return std::get<reference_t>(data_);
}

reference_t *stack_value::get_if_ref() {
    return std::get_if<reference_t>(&data_);
}
const reference_t *stack_value::get_if_ref() const {
    return std::get_if<reference_t>(&data_);
}

// --- Wire Accessors ---

core::managed_wire& stack_value::as_managed_wire() {
    return std::get<core::managed_wire>(data_);
}
const core::managed_wire& stack_value::as_managed_wire() const {
    return std::get<core::managed_wire>(data_);
}

core::managed_wire *stack_value::get_if_managed_wire() {
    return std::get_if<core::managed_wire>(&data_);
}
const core::managed_wire *stack_value::get_if_managed_wire() const {
    return std::get_if<core::managed_wire>(&data_);
}

core::unpacked_wire& stack_value::as_unpacked_wire() {
    return std::get<core::unpacked_wire>(data_);
}
const core::unpacked_wire& stack_value::as_unpacked_wire() const {
    return std::get<core::unpacked_wire>(data_);
}

core::unpacked_wire *stack_value::get_if_unpacked_wire() {
    return std::get_if<core::unpacked_wire>(&data_);
}
const core::unpacked_wire *stack_value::get_if_unpacked_wire() const {
    return std::get_if<core::unpacked_wire>(&data_);
}

// --- Label Accessors ---

// label_t& stack_value::as_label() { return std::get<label_t>(data_); }
// const label_t& stack_value::as_label() const {
//     return std::get<label_t>(data_);
// }

// label_t *stack_value::get_if_label() { return std::get_if<label_t>(&data_); }
// const label_t *stack_value::get_if_label() const {
//     return std::get_if<label_t>(&data_);
// }

// --- Frame Accessors ---

// frame& stack_value::as_frame() {
//     return *std::get<std::unique_ptr<frame>>(data_);
// }

// const frame& stack_value::as_frame() const {
//     return *std::get<std::unique_ptr<frame>>(data_);
// }

// frame *stack_value::get_if_frame() {
//     if (auto *p = std::get_if<std::unique_ptr<frame>>(&data_)) {
//         return p->get();
//     }
//     return nullptr;
// }

// const frame *stack_value::get_if_frame() const {
//     if (auto *p = std::get_if<std::unique_ptr<frame>>(&data_)) {
//         return p->get();
//     }
//     return nullptr;
// }

// --- String Formatting ---

std::string stack_value::to_string() const {
    return std::visit(
        overloaded{[](const numeric_value& n) {
                       uint64_t raw = n.as_u64();
                       double f64   = n.as_f64();

                       return std::format(
                           "Value{{ Hex:{:#018x} | i64:{} | f64:{:.6g} }}",
                           raw,
                           raw,
                           f64);
                   },
                   // [](const label_t& l) {
                   //     return std::format("Label{{ {} }}", l.arity);
                   // },
                   [](const reference_t& ref) -> std::string {
                       if (ref) {
                           return std::format("Ref{{ {} }}", *ref);
                       }
                       return "Null";
                   },
                   // [](const std::unique_ptr<frame>& f) {
                   //     return std::format("Frame{{ .arity={}, .locals={} }}",
                   //                        f->arity(),
                   //                        f->locals().size());
                   // },
                   [](const core::managed_wire& w) { return w.to_string(); },
                   [](const core::unpacked_wire& bits) {
                       std::stringstream ss;
                       ss << "Bits[" << bits.size() << "] = {";
                       for (size_t i = 0; i < bits.size(); i++) {
                           ss << bits[i].to_string() << ", ";
                       }
                       ss << " }";
                       return ss.str();
                   }},
        data_);
}

} // namespace ligero::vm::wasm

#include <ligetron/vm/wasm/types.hpp>

namespace ligero::vm::wasm {

// exec_result implementation
/* ------------------------------------------------------------ */
exec_result::exec_result() : data_(exec_ok{}) {}
exec_result::exec_result(exec_ok ok) : data_(ok) {}
exec_result::exec_result(exec_return ret) : data_(ret) {}
exec_result::exec_result(exec_jump j) : data_(j) {}
exec_result::exec_result(exec_exit e) : data_(e) {}

bool exec_result::ok() const { return std::holds_alternative<exec_ok>(data_); }
bool exec_result::is_exit() const {
    return std::holds_alternative<exec_exit>(data_);
}
bool exec_result::is_jump() const {
    return std::holds_alternative<exec_jump>(data_);
}
bool exec_result::is_return() const {
    return std::holds_alternative<exec_return>(data_);
}

int exec_result::exit_code() const {
    return std::get<exec_exit>(data_).exit_code;
}

bool exec_result::has_unresolved_jump() const {
    if (auto *j = std::get_if<exec_jump>(&data_))
        return j->label > 0;
    return false;
}

bool exec_result::unwind() {
    if (auto *j = std::get_if<exec_jump>(&data_)) {
        if (j->label == 0) {
            data_ = exec_ok{};
            return true; // jump resolved
        }
        --j->label;
    }
    return false; // still jumping or not a jump
}

// sign_kind implementation
/* ------------------------------------------------------------ */
std::string to_string(sign_kind k) {
    switch (k) {
    case sign_kind::sign:
        return "s";
    case sign_kind::unsign:
        return "u";
    default:
        return "<error>";
    }
}

// value_kind implementation
/* ------------------------------------------------------------ */
size_t num_bits_of_kind(value_kind k) {
    switch (k) {
    case value_kind::unit:
        return 0;
    case value_kind::i32:
        return 32;
    case value_kind::i64:
        return 64;
    case value_kind::f32:
        return 32;
    case value_kind::f64:
        return 64;
    default:
        return -1;
    }
}

// function_kind implementation
/* ------------------------------------------------------------ */
function_kind::function_kind(std::vector<value_kind> param,
                             std::vector<value_kind> ret)
    : params(std::move(param)), returns(std::move(ret)) {}

// limits implementation
/* ------------------------------------------------------------ */
limits::limits() : min(0), max(std::nullopt) {}
limits::limits(u64 init) : min(init), max(std::nullopt) {}
limits::limits(u64 init, u64 max) : min(init), max(max) {}

// memory_kind implementation
/* ------------------------------------------------------------ */
memory_kind::memory_kind(limits l) : limit(l) {}

} // namespace ligero::vm::wasm

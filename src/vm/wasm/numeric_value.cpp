#include <stdexcept>

#include <ligetron/vm/wasm/numeric_value.hpp>

namespace ligero::vm::wasm {

numeric_value::numeric_value() : bits_() {}

numeric_value::numeric_value(float f) : bits_(std::bit_cast<uint32_t>(f)) {}

numeric_value::numeric_value(double d) : bits_(std::bit_cast<uint64_t>(d)) {}

numeric_value& numeric_value::operator=(float f) {
    bits_ = std::bit_cast<uint32_t>(f);
    return *this;
}

numeric_value& numeric_value::operator=(double d) {
    bits_ = std::bit_cast<uint64_t>(d);
    return *this;
}

uint32_t numeric_value::as_u32() const { return static_cast<uint32_t>(bits_); }

uint64_t numeric_value::as_u64() const { return bits_; }

float numeric_value::as_f32() const {
    uint32_t low = static_cast<uint32_t>(bits_);
    return std::bit_cast<float>(low);
}

double numeric_value::as_f64() const { return std::bit_cast<double>(bits_); }

std::string numeric_value::to_string(numeric_tag tag) const {
    switch (tag) {
    case numeric_tag::i32:
        return std::to_string(as_u32());
    case numeric_tag::i64:
        return std::to_string(as_u64());
    case numeric_tag::f32:
        return std::to_string(as_f32());
    case numeric_tag::f64:
        return std::to_string(as_f64());
    default:
        throw std::runtime_error("unknown numeric type");
    }
}

} // namespace ligero::vm::wasm

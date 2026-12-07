#include <cassert>

#include <ligetron/core/unpacked_wire.hpp>
#include <ligetron/core/wire.hpp>

namespace ligero::core {

unpacked_wire::unpacked_wire(wire_family type) : type_(type), bits_() {}

unpacked_wire::unpacked_wire(std::vector<managed_wire> bits)
    : bits_(std::move(bits)) {}

unpacked_wire::~unpacked_wire() { destroy(); }

wire_family unpacked_wire::type() const noexcept { return type_; }

size_t unpacked_wire::size() const noexcept { return bits_.size(); }

const managed_wire& unpacked_wire::operator[](size_t i) const {
    return bits_[i];
}

managed_wire& unpacked_wire::operator[](size_t i) { return bits_[i]; }

const std::vector<managed_wire>& unpacked_wire::data() const noexcept {
    return bits_;
}

std::vector<managed_wire>& unpacked_wire::data() noexcept { return bits_; }

void unpacked_wire::destroy() {
    // Enforce reverse-order destruction of elements
    while (!bits_.empty()) {
        bits_.pop_back();
    }
}

void unpacked_wire::push_lsb(const managed_wire& w, size_t count) {
    bits_.insert(bits_.begin(), count, w);
}

void unpacked_wire::push_msb(const managed_wire& w, size_t count) {
    for (size_t i = 0; i < count; i++) {
        bits_.push_back(w);
    }
}

void unpacked_wire::pop_lsb(size_t n) {
    assert(n <= size());
    // Enforce reverse-order destruction by manually calling `reset()`
    for (int i = n - 1; i >= 0; --i) {
        bits_[i].destroy();
    }
    bits_.erase(bits_.begin(), bits_.begin() + n);
}

void unpacked_wire::pop_msb(size_t n) {
    assert(n <= size());
    // Enforce reverse-order destruction by manually calling `pop_back()`
    for (size_t i = 0; i < n; i++) {
        bits_.pop_back();
    }
}

} // namespace ligero::core

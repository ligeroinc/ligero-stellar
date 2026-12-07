#include <ligetron/core/managed_wire.hpp>

namespace ligero::core {

managed_wire::managed_wire(typename managed_wire::storage_type data)
    : data_(std::move(data)) {}

managed_wire::managed_wire(util::resource_ptr<wire> ptr)
    : data_(std::move(ptr).into_shared()) {}

wire *managed_wire::get() const noexcept { return data_.get(); }

void managed_wire::destroy() { data_.reset(); }

wire_family managed_wire::type() const noexcept { return data_->type(); }

void managed_wire::set_u32(uint32_t v) { data_->set_u32(v); }
void managed_wire::set_u64(uint64_t v) { data_->set_u64(v); }

uint32_t managed_wire::get_u32() const { return data_->get_u32(); }

uint64_t managed_wire::get_u64() const { return data_->get_u64(); }

std::string managed_wire::to_string() const { return data_->to_string(); }

managed_wire::operator bool() const noexcept {
    return static_cast<bool>(data_);
}

const typename managed_wire::storage_type& managed_wire::data() const noexcept {
    return data_;
}

typename managed_wire::storage_type& managed_wire::data() noexcept {
    return data_;
}

} // namespace ligero::core

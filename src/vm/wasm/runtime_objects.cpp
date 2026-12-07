#include <ligetron/vm/wasm/runtime_objects.hpp>

namespace ligero::vm::wasm {

namespace icl = boost::icl;

// Function Instance
/* ------------------------------------------------------------ */
function_instance::function_instance(function_kind k) : kind(k) {}
function_instance::function_instance(function_kind k,
                                     const module_instance *module)
    : kind(k), module(module) {}

// Table Instance
/* ------------------------------------------------------------ */
table_instance::table_instance(table_kind k, const std::vector<reference_t>& e)
    : kind(k), elem(e) {}

// Element Instance
/* ------------------------------------------------------------ */
element_instance::element_instance(value_kind k,
                                   const std::vector<reference_t>& vec)
    : kind(k), elem(vec) {}

// Data Instance
/* ------------------------------------------------------------ */
data_instance::data_instance(const std::vector<u8>& d) : data(d) {}

// Memory Instance
/* ------------------------------------------------------------ */
memory_instance::memory_instance(memory_kind k, size_t mem_size)
    : kind(k), data(mem_size, 0) {}

void memory_instance::mark_secret_closed(u32 begin, u32 end) {
    secret_set_ += icl::discrete_interval<u32>::right_open(begin, end);
}

void memory_instance::unmark_closed(u32 begin, u32 end) {
    secret_set_ -= icl::discrete_interval<u32>::right_open(begin, end);
}

bool memory_instance::contains_secret(u32 begin, u32 end) {
    return icl::intersects(secret_set_,
                           icl::discrete_interval<u32>::right_open(begin, end));
}

bool memory_instance::contains_secret(u32 x) {
    return icl::contains(secret_set_, x);
}

void memory_instance::memcpy_secrets(u32 dst, const u32 src, size_t count) {
    if (src + count > data.size()) {
        throw wasm_trap("memcpy_secrets: src out of range");
    }

    if (dst + count > data.size()) {
        throw wasm_trap("memcpy_secrets: dst out of range");
    }

    // Step 1: Collect all intervals overlap with range [src, src + count)
    //         and map it to [dst, dst + count)
    icl::interval_set<u32> dst_secret_set;
    auto src_range = icl::discrete_interval<u32>::right_open(src, src + count);
    auto [sec_begin, sec_end] = secret_set_.equal_range(src_range);
    const u32 offset          = dst - src;

    for (auto it = sec_begin; it != sec_end; ++it) {
        const u32 dst_lower = it->lower() + offset;
        const u32 dst_upper = it->upper() + offset;
        auto dst_interval =
            icl::discrete_interval<u32>::right_open(dst_lower, dst_upper);

        dst_secret_set += dst_interval;
    }

    // Step 2: Unmark all secrets within [dst, dst + count)
    auto dst_range = icl::discrete_interval<u32>::right_open(dst, dst + count);
    secret_set_ -= dst_range;

    // Step 3: Add the intersection of adjusted src and [dst, dst + count)
    //         to secret set since the set from step 1 may contain
    //         out of range intervals.
    secret_set_ += dst_secret_set & dst_range;

    // Use std::memmove to handle overlapping case
    std::memmove(data.data() + dst, data.data() + src, count);
}

// Allocation Helpers
/* ------------------------------------------------------------ */

index_t allocate_function(store_t& store,
                          const module_instance *inst,
                          const wabt::Func& func,
                          bool is_imported,
                          std::string module_name,
                          std::string field_name) {
    std::vector<value_kind> local_type;
    for (const auto& type : func.local_types) {
        local_type.push_back(transpile_wabt_type(type));
    }

    std::vector<instr_ptr> body =
        transpile(func.exprs.begin(), func.exprs.end());

    std::vector<value_kind> param, result;
    for (const auto& type : func.decl.sig.param_types) {
        param.push_back(transpile_wabt_type(type));
    }

    for (const auto& type : func.decl.sig.result_types) {
        result.push_back(transpile_wabt_type(type));
    }

    std::variant<function_instance::func_code, function_instance::host_code>
        code;
    if (is_imported) {
        code = function_instance::host_code{
            .type_index  = func.decl.type_var.index(),
            .local_types = std::move(local_type),
            .module      = module_name,
            .name        = field_name,
            .func        = [module_name, field_name]() -> exec_result {
                throw wasm_trap(std::format(
                    "Invalid call to uninitialized host function {}::{}",
                    module_name,
                    field_name));
            }};
    } else {
        code = function_instance::func_code{
            .type_index  = func.decl.type_var.index(),
            .local_types = std::move(local_type),
            .body        = std::move(body)};
    }

    return store.emplace_back<function_instance>(
        func.name,
        function_kind{std::move(param), std::move(result)},
        inst,
        std::move(code));
}

index_t
allocate_table(store_t& store, const wabt::Table& table, reference_t init_val) {
    limits limit{table.elem_limits.initial};
    if (table.elem_limits.has_max)
        limit.max.emplace(table.elem_limits.max);

    value_kind type = transpile_wabt_type(table.elem_type);
    return store.emplace_back<table_instance>(
        table_kind{type, limit},
        std::vector<reference_t>(table.elem_limits.initial, init_val));
}

index_t allocate_memory(store_t& store, const wabt::Memory& memory) {
    limits limit{memory.page_limits.initial};
    if (memory.page_limits.has_max)
        limit.max.emplace(memory.page_limits.max);

    size_t memory_size =
        std::max<u64>(limit.min, 256) + 128; // 16MB heap + 8MB stack

    return store.emplace_back<memory_instance>(
        memory_kind{limit}, memory_instance::page_size * memory_size);
}

} // namespace ligero::vm::wasm

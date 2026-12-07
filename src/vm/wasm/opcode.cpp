#include <ligetron/vm/wasm/opcode.hpp>

namespace ligero::vm::wasm {

using namespace std::string_literals;

std::string_view opcode::to_string(kind tag) {
    switch (tag) {
    case nop:
        return "nop";

    case inn_const:
        return "inn_const";
    case inn_clz:
        return "inn_clz";
    case inn_ctz:
        return "inn_ctz";
    case inn_popcnt:
        return "inn_popcnt";
    case inn_eqz:
        return "inn_eqz";
    case inn_add:
        return "inn_add";
    case inn_sub:
        return "inn_sub";
    case inn_mul:
        return "inn_mul";
    case inn_div_sx:
        return "inn_div_sx";
    case inn_rem_sx:
        return "inn_rem_sx";
    case inn_and:
        return "inn_and";
    case inn_or:
        return "inn_or";
    case inn_xor:
        return "inn_xor";
    case inn_shl:
        return "inn_shl";
    case inn_shr_sx:
        return "inn_shr_sx";
    case inn_rotl:
        return "inn_rotl";
    case inn_rotr:
        return "inn_rotr";
    case inn_eq:
        return "inn_eq";
    case inn_ne:
        return "inn_ne";
    case inn_lt_sx:
        return "inn_lt_sx";
    case inn_gt_sx:
        return "inn_gt_sx";
    case inn_le_sx:
        return "inn_le_sx";
    case inn_ge_sx:
        return "inn_ge_sx";
    case inn_extend8_s:
        return "inn_extend8_s";
    case inn_extend16_s:
        return "inn_extend16_s";
    case i64_extend32_s:
        return "i64_extend32_s";
    case i64_extend_i32_sx:
        return "i64_extend_i32_sx";
    case i32_wrap_i64:
        return "i32_wrap_i64";

    case fnn_const:
        return "fnn_const";
    case fnn_eq:
        return "fnn_eq";
    case fnn_ne:
        return "fnn_ne";
    case fnn_lt:
        return "fnn_lt";
    case fnn_gt:
        return "fnn_gt";
    case fnn_le:
        return "fnn_le";
    case fnn_ge:
        return "fnn_ge";
    case fnn_abs:
        return "fnn_abs";
    case fnn_neg:
        return "fnn_neg";
    case fnn_ceil:
        return "fnn_ceil";
    case fnn_floor:
        return "fnn_floor";
    case fnn_trunc:
        return "fnn_trunc";
    case fnn_nearest:
        return "fnn_nearest";
    case fnn_sqrt:
        return "fnn_sqrt";
    case fnn_add:
        return "fnn_add";
    case fnn_sub:
        return "fnn_sub";
    case fnn_mul:
        return "fnn_mul";
    case fnn_div:
        return "fnn_div";
    case fnn_min:
        return "fnn_min";
    case fnn_max:
        return "fnn_max";
    case fnn_copysign:
        return "fnn_copysign";

    case f32_convert_i32_s:
        return "f32_convert_i32_s";
    case f32_convert_i32_u:
        return "f32_convert_i32_u";
    case f32_convert_i64_s:
        return "f32_convert_i64_s";
    case f32_convert_i64_u:
        return "f32_convert_i64_u";
    case f32_demote_f64:
        return "f32_demote_f64";
    case f64_convert_i32_s:
        return "f64_convert_i32_s";
    case f64_convert_i32_u:
        return "f64_convert_i32_u";
    case f64_convert_i64_s:
        return "f64_convert_i64_s";
    case f64_convert_i64_u:
        return "f64_convert_i64_u";
    case f64_promote_f32:
        return "f64_promote_f32";

    case i32_reinterpret_f32:
        return "i32_reinterpret_f32";
    case i64_reinterpret_f64:
        return "i64_reinterpret_f64";
    case f32_reinterpret_i32:
        return "f32_reinterpret_i32";
    case f64_reinterpret_i64:
        return "f64_reinterpret_i64";

    case i32_trunc_f32_s:
        return "i32_trunc_f32_s";
    case i32_trunc_f32_u:
        return "i32_trunc_f32_u";
    case i32_trunc_f64_s:
        return "i32_trunc_f64_s";
    case i32_trunc_f64_u:
        return "i32_trunc_f64_u";
    case i64_trunc_f32_s:
        return "i64_trunc_f32_s";
    case i64_trunc_f32_u:
        return "i64_trunc_f32_u";
    case i64_trunc_f64_s:
        return "i64_trunc_f64_s";
    case i64_trunc_f64_u:
        return "i64_trunc_f64_u";

    case i32_trunc_sat_f32_s:
        return "i32_trunc_sat_f32_s";
    case i32_trunc_sat_f32_u:
        return "i32_trunc_sat_f32_u";
    case i32_trunc_sat_f64_s:
        return "i32_trunc_sat_f64_s";
    case i32_trunc_sat_f64_u:
        return "i32_trunc_sat_f64_u";
    case i64_trunc_sat_f32_s:
        return "i64_trunc_sat_f32_s";
    case i64_trunc_sat_f32_u:
        return "i64_trunc_sat_f32_u";
    case i64_trunc_sat_f64_s:
        return "i64_trunc_sat_f64_s";
    case i64_trunc_sat_f64_u:
        return "i64_trunc_sat_f64_u";

    case inn_load:
        return "inn_load";
    case inn_store:
        return "inn_store";
    case inn_load8_sx:
        return "inn_load8_sx";
    case inn_load16_sx:
        return "inn_load16_sx";
    case i64_load32_sx:
        return "i64_load32_sx";
    case inn_store8:
        return "inn_store8";
    case inn_store16:
        return "inn_store16";
    case i64_store32:
        return "i64_store32";

    case fnn_load:
        return "fnn_load";
    case fnn_store:
        return "fnn_store";

    case ref_null:
        return "ref_null";
    case ref_is_null:
        return "ref_is_null";
    case ref_func:
        return "ref_func";

    case drop:
        return "drop";
    case select:
        return "select";

    case local_get:
        return "local_get";
    case local_set:
        return "local_set";
    case local_tee:
        return "local_tee";
    case global_get:
        return "global_get";
    case global_set:
        return "global_set";

    case table_get:
        return "table_get";
    case table_set:
        return "table_set";
    case table_size:
        return "table_size";
    case table_grow:
        return "table_grow";
    case table_fill:
        return "table_fill";
    case table_copy:
        return "table_copy";
    case table_init:
        return "table_init";
    case elem_drop:
        return "elem_drop";

    case memory_size:
        return "memory_size";
    case memory_grow:
        return "memory_grow";
    case memory_fill:
        return "memory_fill";
    case memory_copy:
        return "memory_copy";
    case memory_init:
        return "memory_init";
    case data_drop:
        return "data_drop";

    case unreachable:
        return "unreachable";
    case total_size:
        return "total_size";

    default:
        return "unknown";
    }
}

structured_instr::structured_instr(tag t) : kind(t) {}

basic_block::basic_block() : structured_instr(structured_instr::basic_block) {}

std::string basic_block::name() const {
    return "BasicBlock id="s + std::to_string(id);
}

scoped_block::scoped_block()
    : structured_instr(structured_instr::scoped_block) {}

std::string scoped_block::name() const { return "ScopedBlock"; }

loop::loop() : structured_instr(structured_instr::loop) {}

std::string loop::name() const { return "Loop"; }

if_then_else::if_then_else()
    : structured_instr(structured_instr::if_then_else) {}

std::string if_then_else::name() const { return "IfThenElse"; }

br::br(index_t l) : structured_instr(structured_instr::br), label(l) {}

std::string br::name() const { return "Br"; }

br_if::br_if(index_t l) : structured_instr(structured_instr::br_if), label(l) {}

std::string br_if::name() const { return "BrIf"; }

br_table::br_table(std::vector<index_t> bs, index_t t)
    : structured_instr(structured_instr::br_table), branches(std::move(bs)),
      default_(t) {}

std::string br_table::name() const { return "BrTable"; }

call::call(index_t f) : structured_instr(structured_instr::call), func(f) {}

std::string call::name() const { return "Call"; }

call_indirect::call_indirect(index_t tab, index_t type)
    : structured_instr(structured_instr::call_indirect), table_index(tab),
      type_index(type) {}

std::string call_indirect::name() const { return "CallIndirect"; }

ret::ret() : structured_instr(structured_instr::ret) {}

std::string ret::name() const { return "Return"; }

} // namespace ligero::vm::wasm

#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>
#include <ligetron/core/hybrid/common.hpp>
#include <ligetron/core/hybrid/verifier.hpp>
#include <ligetron/ff/bn254fr.hpp>

namespace ligero::core::hybrid {
namespace json_detail {

using json = nlohmann::json;

inline void keys(const json& object, std::initializer_list<std::string_view> names) {
    validation::require(object.is_object() && object.size() == names.size(),
                        "Hybrid JSON has missing or unknown fields");
    for (auto name : names)
        validation::require(object.contains(std::string(name)), "Missing hybrid JSON field");
}

inline uint64_t integer(const json& value, uint64_t maximum = UINT64_MAX) {
    validation::require(value.is_number_integer() &&
                            (value.is_number_unsigned() || value.get<int64_t>() >= 0),
                        "Hybrid JSON requires a nonnegative integer");
    const uint64_t result = value.get<uint64_t>();
    validation::require(result <= maximum, "Hybrid JSON integer is out of range");
    return result;
}

inline std::vector<uint32_t> u32s(const json& value, size_t expected) {
    validation::require(value.is_array() && value.size() == expected,
                        "Hybrid JSON array has wrong length");
    std::vector<uint32_t> result;
    result.reserve(expected);
    for (const auto& word : value) result.push_back(static_cast<uint32_t>(integer(word, UINT32_MAX)));
    return result;
}

inline std::string hex(std::span<const uint8_t> bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result(bytes.size() * 2, '0');
    for (size_t i = 0; i < bytes.size(); ++i) {
        result[2 * i] = digits[bytes[i] >> 4];
        result[2 * i + 1] = digits[bytes[i] & 15];
    }
    return result;
}

inline std::vector<uint8_t> unhex(const json& value, size_t expected) {
    validation::require(value.is_string(), "Hybrid JSON requires a hex string");
    const auto& text = value.get_ref<const std::string&>();
    validation::require(text.size() == expected * 2, "Hybrid hex value has wrong size");
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::runtime_error("Noncanonical hybrid hex encoding");
    };
    std::vector<uint8_t> result(expected);
    for (size_t i = 0; i < expected; ++i)
        result[i] = (nibble(text[2 * i]) << 4) | nibble(text[2 * i + 1]);
    return result;
}

inline std::string digest_hex(const digest& value) { return hex(value.data); }

inline digest parse_digest(const json& value) {
    const auto bytes = unhex(value, 32);
    digest result;
    std::memcpy(result.data, bytes.data(), bytes.size());
    return result;
}

inline json opening_json(const decommitment& value) {
    json nodes = json::array();
    for (size_t position : validation::sibling_positions(value.known_index(), value.size()))
        nodes.push_back(json::array({position, digest_hex(value[position])}));
    return { {"tree_size", value.size()}, {"indices", value.known_index()}, {"nodes", nodes} };
}

inline decommitment parse_opening(const json& value, const relation& rel) {
    keys(value, {"tree_size", "indices", "nodes"});
    const size_t tree_size = 2 * size_t(rel.codeword_size) - 1;
    validation::require(integer(value.at("tree_size")) == tree_size,
                        "Hybrid Merkle tree size differs from setup");
    const auto indices = u32s(value.at("indices"), rel.sample_size);
    validation::sampling(indices, rel);
    const auto positions = validation::sibling_positions(indices, tree_size);
    const auto& nodes = value.at("nodes");
    validation::require(nodes.is_array() && nodes.size() == positions.size(),
                        "Invalid hybrid Merkle node count");
    decommitment result(tree_size, indices);
    for (size_t i = 0; i < positions.size(); ++i) {
        validation::require(nodes[i].is_array() && nodes[i].size() == 2 &&
                                integer(nodes[i][0]) == positions[i],
                            "Noncanonical hybrid Merkle node position");
        result.insert(positions[i], parse_digest(nodes[i][1]));
    }
    return result;
}

inline json rows_json(const std::vector<preprocessing::sampled_row>& rows) {
    json result = json::array();
    for (const auto& row : rows)
        result.push_back({{"tag", static_cast<uint8_t>(row.tag)}, {"limbs", row.flattened_limbs}});
    return result;
}

inline std::vector<preprocessing::sampled_row> parse_rows(const json& value, const relation& rel,
                                                        bool second) {
    validation::require(value.is_array() && value.size() == rel.layout.size(),
                        "Hybrid sampled row count differs from setup");
    std::vector<preprocessing::sampled_row> result;
    result.reserve(value.size());
    for (size_t i = 0; i < value.size(); ++i) {
        keys(value[i], {"tag", "limbs"});
        const auto expected_tag = validation::row_tag(rel.layout[i], second);
        validation::require(integer(value[i].at("tag"), UINT8_MAX) == static_cast<uint8_t>(expected_tag),
                            "Hybrid row tag differs from trusted layout");
        auto limbs = u32s(value[i].at("limbs"), size_t(rel.layout[i]) * rel.sample_size * 8);
        validation::fields<ff::bn254fr>(limbs, size_t(rel.layout[i]) * rel.sample_size);
        result.push_back({expected_tag, std::move(limbs)});
    }
    return result;
}

inline field_limbs parse_scalar(const json& value) {
    const auto words = u32s(value, 8);
    validation::field<ff::bn254fr>(words);
    field_limbs result;
    std::ranges::copy(words, result.begin());
    return result;
}

} // namespace json_detail

inline nlohmann::json relation_to_json(const relation& value) {
    auto result = nlohmann::json{{"schema", "ligetron.hybrid.groth16.relation.v1"}, {"id", value.id},
            {"program_hash", json_detail::digest_hex(value.program_hash)},
            {"packing_size", value.packing_size}, {"codeword_size", value.codeword_size},
            {"sample_size", value.sample_size}, {"security_level", value.security_level},
            {"relation_rows", value.relation_rows}, {"columns", value.columns},
            {"layout", value.layout}, {"statement", value.statement},
            {"matrix_digest", value.matrix_digest}, {"vk_digest", value.vk_digest}};
    if (value.columns_protocol) {
        result["schema"] = value.public_input_count ? "ligetron.hybrid.columns.relation.v3" : "ligetron.hybrid.columns.relation.v2";
        result["hash"] = value.hash;
        if (value.public_input_count) result["public_input_count"] = value.public_input_count;
        if (value.masked_columns) {
            result["schema"]="ligetron.hybrid.columns.relation.v4";
            result["masking"]="coset3-v1"; result["coset_shift"]=value.coset_shift;
        }
    }
    return result;
}

inline relation relation_from_json(const nlohmann::json& value) {
    using namespace json_detail;
    const bool masked = value.at("schema") == "ligetron.hybrid.columns.relation.v4";
    const bool dynamic = masked || value.at("schema") == "ligetron.hybrid.columns.relation.v3";
    const bool columns = dynamic || value.at("schema") == "ligetron.hybrid.columns.relation.v2";
    auto canonical = value;
    if (columns) canonical.erase("hash");
    if (dynamic) canonical.erase("public_input_count");
    if (masked) { canonical.erase("masking"); canonical.erase("coset_shift"); }
    keys(canonical, {"schema", "id", "program_hash", "packing_size", "codeword_size", "sample_size",
                 "security_level", "relation_rows", "columns", "layout", "statement",
                 "matrix_digest", "vk_digest"});
    validation::require(columns || value.at("schema") == "ligetron.hybrid.groth16.relation.v1",
                        "Unsupported hybrid relation schema");
    relation result;
    result.columns_protocol = columns;
    result.masked_columns = masked;
    if (masked) {
        validation::require(value.at("masking")=="coset3-v1","Unsupported masking protocol");
        result.coset_shift=value.at("coset_shift").get<std::string>();
    }
    if (dynamic) {
        result.public_input_count = integer(value.at("public_input_count"),64);
        validation::require(result.public_input_count > 0, "Empty dynamic public input relation");
    }
    if (columns) {
        result.hash = value.at("hash").get<std::string>();
        validation::require(result.hash == "sha256" || result.hash == "poseidon1", "Unsupported column hash");
    }
    result.id = value.at("id").get<std::string>();
    result.program_hash = parse_digest(value.at("program_hash"));
    result.packing_size = integer(value.at("packing_size"), UINT32_MAX);
    result.codeword_size = integer(value.at("codeword_size"), UINT32_MAX);
    result.sample_size = integer(value.at("sample_size"), UINT32_MAX);
    result.security_level = integer(value.at("security_level"), UINT32_MAX);
    result.relation_rows = integer(value.at("relation_rows"), UINT32_MAX);
    result.columns = integer(value.at("columns"), UINT32_MAX);
    result.layout = u32s(value.at("layout"), value.at("layout").size());
    result.statement = value.at("statement").get<std::string>();
    result.matrix_digest = value.at("matrix_digest").get<std::string>();
    result.vk_digest = value.at("vk_digest").get<std::string>();
    validation::relation_shape(result);
    // The statement has one canonical JSON encoding, avoiding multiple setup
    // identities for formatting variations of the same public configuration.
    validation::require(nlohmann::json::parse(result.statement).dump() == result.statement,
                        "Noncanonical hybrid public statement");
    return result;
}

inline nlohmann::json proof_to_json(const proof& value) {
    using namespace json_detail;
    if (value.columns_protocol) {
        nlohmann::json result = {
        {"schema", value.public_inputs.empty() ? "ligetron.hybrid.columns.proof.v2" : "ligetron.hybrid.columns.proof.v3"}, {"relation_id", value.relation_id},
        {"stage1", {{"root", digest_hex(value.stage1_root)},
                    {"opening", opening_json(value.stage1_decommit)},
                    {"rows", rows_json(value.sampled_stage1_rows)}}},
        {"coefficient_rows", rows_json(value.sampled_stage2_rows)}, {"indices", value.indices},
        {"instance_sum", value.instance_sum}, {"v", value.v}, {"code1", value.code1},
        {"linear", value.linear}, {"quadratic", value.quadratic}, {"groth16", hex(value.groth16)}};
        if (!value.public_inputs.empty()) result["public_inputs"] = value.public_inputs;
        if (value.masked_columns) {
            result["schema"]="ligetron.hybrid.columns.proof.v4";
            result["stage1"]["mask_rows"]=value.mask_rows;
        }
        return result;
    }
    return {{"schema", "ligetron.hybrid.groth16.proof.v1"}, {"relation_id", value.relation_id},
            {"stage1", {{"root", digest_hex(value.stage1_root)},
                        {"opening", opening_json(value.stage1_decommit)},
                        {"rows", rows_json(value.sampled_stage1_rows)}}},
            {"stage2", {{"root", digest_hex(value.stage2_root)},
                        {"opening", opening_json(value.stage2_decommit)},
                        {"rows", rows_json(value.sampled_stage2_rows)}}},
            {"instance_sum", value.instance_sum}, {"v", value.v},
            {"code1", value.code1}, {"code2", value.code2}, {"linear", value.linear},
            {"quadratic", value.quadratic}, {"fingerprint", value.fingerprint},
            {"groth16", hex(value.groth16)}};
}

inline proof proof_from_json(const nlohmann::json& value, const relation& rel) {
    using namespace json_detail;
    validation::relation_shape(rel);
    if (rel.columns_protocol) {
        if (rel.public_input_count)
            keys(value, {"schema", "relation_id", "stage1", "coefficient_rows", "indices", "instance_sum", "v",
                         "code1", "linear", "quadratic", "groth16", "public_inputs"});
        else
            keys(value, {"schema", "relation_id", "stage1", "coefficient_rows", "indices", "instance_sum", "v",
                         "code1", "linear", "quadratic", "groth16"});
        validation::require(value.at("schema") == (rel.masked_columns ? "ligetron.hybrid.columns.proof.v4" : rel.public_input_count ? "ligetron.hybrid.columns.proof.v3" : "ligetron.hybrid.columns.proof.v2"), "Wrong columns proof schema");
        proof result; result.columns_protocol = true; result.masked_columns=rel.masked_columns;
        if (rel.public_input_count) {
            const auto& inputs = value.at("public_inputs");
            validation::require(inputs.is_array() && inputs.size() == rel.public_input_count, "Wrong public input count");
            for (const auto& input : inputs) result.public_inputs.push_back(parse_scalar(input));
        }
        result.relation_id = value.at("relation_id").get<std::string>();
        validation::require(result.relation_id == rel.id, "Hybrid proof relation identity mismatch");
        const auto& stage_json = value.at("stage1");
        if (rel.masked_columns) {
            keys(stage_json,{"root","opening","rows","mask_rows"});
            const auto& masks=stage_json.at("mask_rows");
            validation::require(masks.is_array() && masks.size()==3,"Expected three opened masking rows");
            for (size_t i=0;i<3;++i) {
                result.mask_rows[i]=u32s(masks[i],size_t(rel.sample_size)*8);
                validation::fields<ff::bn254fr>(result.mask_rows[i],rel.sample_size);
            }
        } else keys(stage_json, {"root", "opening", "rows"});
        result.stage1_root = parse_digest(stage_json.at("root"));
        result.stage1_decommit = parse_opening(stage_json.at("opening"), rel);
        result.sampled_stage1_rows = parse_rows(stage_json.at("rows"), rel, false);
        result.sampled_stage2_rows = parse_rows(value.at("coefficient_rows"), rel, true);
        result.indices = u32s(value.at("indices"), rel.sample_size);
        validation::sampling(result.indices, rel);
        validation::require(result.indices == result.stage1_decommit.known_index(), "Opening indices disagree");
        result.instance_sum = parse_scalar(value.at("instance_sum")); result.v = parse_scalar(value.at("v"));
        auto row = [&](const char* key) {
            auto limbs = u32s(value.at(key), size_t(rel.codeword_size) * 8);
            validation::fields<ff::bn254fr>(limbs, rel.codeword_size); return limbs;
        };
        result.code1 = row("code1"); result.linear = row("linear"); result.quadratic = row("quadratic");
        validation::require(value.at("groth16").is_string(), "Missing column Groth16 proof");
        const auto bytes = value.at("groth16").get_ref<const std::string&>().size();
        validation::require(bytes > 0 && bytes <= 8192 && bytes % 2 == 0, "Invalid column Groth16 proof size");
        result.groth16 = unhex(value.at("groth16"), bytes / 2);
        return result;
    }
    keys(value, {"schema", "relation_id", "stage1", "stage2", "instance_sum", "v",
                 "code1", "code2", "linear", "quadratic", "fingerprint", "groth16"});
    validation::require(value.at("schema") == "ligetron.hybrid.groth16.proof.v1",
                        "Unsupported hybrid proof schema");
    proof result;
    result.relation_id = value.at("relation_id").get<std::string>();
    validation::require(result.relation_id == rel.id, "Hybrid proof relation identity mismatch");
    for (bool second : {false, true}) {
        const auto& stage_json = value.at(second ? "stage2" : "stage1");
        keys(stage_json, {"root", "opening", "rows"});
        (second ? result.stage2_root : result.stage1_root) = parse_digest(stage_json.at("root"));
        (second ? result.stage2_decommit : result.stage1_decommit) =
            parse_opening(stage_json.at("opening"), rel);
        (second ? result.sampled_stage2_rows : result.sampled_stage1_rows) =
            parse_rows(stage_json.at("rows"), rel, second);
    }
    validation::require(result.stage1_decommit.known_index() == result.stage2_decommit.known_index(),
                        "Hybrid stages use different sampling sets");
    result.instance_sum = parse_scalar(value.at("instance_sum"));
    result.v = parse_scalar(value.at("v"));
    auto row = [&](const char* key) {
        auto limbs = u32s(value.at(key), size_t(rel.codeword_size) * 8);
        validation::fields<ff::bn254fr>(limbs, rel.codeword_size);
        return limbs;
    };
    result.code1 = row("code1");
    result.code2 = row("code2");
    result.linear = row("linear");
    result.quadratic = row("quadratic");
    result.fingerprint = row("fingerprint");
    validation::require(value.at("groth16").is_string(), "Missing hybrid Groth16 proof");
    const size_t proof_hex_size = value.at("groth16").get_ref<const std::string&>().size();
    validation::require(proof_hex_size > 0 && proof_hex_size <= 8192 && proof_hex_size % 2 == 0,
                        "Invalid hybrid Groth16 proof size");
    result.groth16 = unhex(value.at("groth16"), proof_hex_size / 2);
    return result;
}

} // namespace ligero::core::hybrid

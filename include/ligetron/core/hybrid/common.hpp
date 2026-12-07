#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include <ligetron/core/preprocessing/sampled_row.hpp>
#include <zkp/merkle_tree.hpp>

namespace ligero::core::hybrid {

using digest = vm::zkp::sha256::digest;
using field_limbs = std::array<uint32_t, 8>;
using decommitment = vm::zkp::merkle_tree<vm::zkp::sha256>::decommitment;

enum class stage { extract, stage1, stage2, stage5, stage6 };

template <typename Field>
struct challenges { Field r, s, code1, code2, quadratic; };

struct extraction_info {
    uint32_t relation_rows = 0;
    uint32_t columns = 0;
    uint64_t entries = 0;
};

// A verifier loads this from its trusted setup, never from the proof envelope.
struct relation {
    bool columns_protocol = false;
    bool masked_columns = false;
    std::string coset_shift = "1";
    std::string hash = "sha256";
    digest program_hash{};
    uint32_t packing_size = 0;
    uint32_t codeword_size = 0;
    uint32_t sample_size = 0;
    uint32_t security_level = 0;
    uint32_t relation_rows = 0;
    uint32_t columns = 0;
    std::vector<uint32_t> layout; // chronological events: 1=linear, 3=quadratic
    uint32_t public_input_count = 0; // v3: first rows bind these dynamic instance wires
    std::string statement;       // canonical JSON, public values/private shapes
    std::string matrix_digest;
    std::string vk_digest;
    std::string id;
};

struct proof {
    bool columns_protocol = false;
    bool masked_columns = false;
    std::array<std::vector<uint32_t>,3> mask_rows;
    std::vector<uint32_t> indices;
    std::string relation_id;
    std::vector<field_limbs> public_inputs;
    digest stage1_root{}, stage2_root{};
    decommitment stage1_decommit{0, {}}, stage2_decommit{0, {}};
    std::vector<preprocessing::sampled_row> sampled_stage1_rows, sampled_stage2_rows;
    field_limbs instance_sum{}, v{};
    std::vector<uint32_t> code1, code2, linear, quadratic, fingerprint;
    std::vector<uint8_t> groth16;
};

} // namespace ligero::core::hybrid

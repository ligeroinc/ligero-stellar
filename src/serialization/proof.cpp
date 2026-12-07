/*
 * Copyright (C) 2023-2026 Ligero, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <ligetron/serialization/proof.hpp>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_set>
#include <utility>

#include <google/protobuf/timestamp.pb.h>

#include <common.pb.h>
#include <ligero_proof.pb.h>

namespace ligero::serialization {
namespace {

using hasher = vm::params::hasher;
using digest = hasher::digest;
using decommitment = vm::zkp::merkle_tree<hasher>::decommitment;

constexpr uint32_t proof_schema_version = 1u;
constexpr int64_t min_timestamp_seconds = -62'135'596'800;
constexpr int64_t max_timestamp_seconds = 253'402'300'799;
constexpr size_t field_element_limb_count =
    std::tuple_size_v<core::preprocessing::proof::field_element_limbs>;

void digest_to_proto(ligero::common::v1::HashDigest* out, const digest& value) {
    out->set_value(value.data, hasher::digest_size);
}

digest digest_from_proto(const ligero::common::v1::HashDigest& encoded) {
    if (encoded.value().size() != hasher::digest_size) {
        throw std::runtime_error("Proof contains a digest with the wrong size");
    }

    digest value;
    std::memcpy(value.data, encoded.value().data(), hasher::digest_size);
    return value;
}

void u32_vector_to_proto(ligero::v1::FixedU32Vector* out, const std::vector<uint32_t>& values) {
    out->mutable_values()->Reserve(static_cast<int>(values.size()));
    for (uint32_t value : values) {
        out->add_values(value);
    }
}

std::vector<uint32_t> u32_vector_from_proto(const ligero::v1::FixedU32Vector& encoded) {
    std::vector<uint32_t> values(static_cast<size_t>(encoded.values_size()));
    for (int i = 0; i < encoded.values_size(); ++i) {
        values[static_cast<size_t>(i)] = encoded.values(i);
    }
    return values;
}

void validate_metadata(const proof_metadata& value) {
    if (value.prover_version.empty() || value.packing_size == 0u || value.codeword_size == 0u ||
        value.sample_size == 0u || value.security_level == 0u) {
        throw std::runtime_error("Proof metadata is incomplete");
    }
    if (!std::has_single_bit(value.packing_size) || value.sample_size >= value.packing_size ||
        static_cast<uint64_t>(value.packing_size) * 4u != value.codeword_size) {
        throw std::runtime_error("Proof metadata has inconsistent matrix dimensions");
    }
}

void metadata_to_proto(ligero::v1::ProofMetadata* out, const proof_metadata& value,
                       ligero::common::v1::ProofType proof_type) {
    validate_metadata(value);

    out->set_prover_version(value.prover_version);
    out->set_proof_schema_version(proof_schema_version);
    out->set_proof_type(proof_type);
    digest_to_proto(out->mutable_program_hash(), value.program_hash);
    out->set_packing_size(value.packing_size);
    out->set_codeword_size(value.codeword_size);
    out->set_sample_size(value.sample_size);
    out->set_security_level(value.security_level);

    const auto generated_at = std::chrono::system_clock::now();
    const auto seconds =
        std::chrono::duration_cast<std::chrono::seconds>(generated_at.time_since_epoch());
    const auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(
                           generated_at.time_since_epoch() - seconds)
                           .count();
    out->mutable_generated_at()->set_seconds(seconds.count());
    out->mutable_generated_at()->set_nanos(static_cast<int32_t>(nanos));
}

proof_metadata metadata_from_proto(const ligero::v1::ProofMetadata& encoded,
                                   ligero::common::v1::ProofType expected_type) {
    if (encoded.proof_schema_version() != proof_schema_version) {
        throw std::runtime_error("Unsupported proof schema version");
    }
    if (encoded.proof_type() != expected_type) {
        throw std::runtime_error("Proof metadata has the wrong proof type");
    }
    if (!encoded.has_program_hash() || !encoded.has_generated_at()) {
        throw std::runtime_error("Proof metadata is missing required fields");
    }
    if (encoded.generated_at().seconds() < min_timestamp_seconds ||
        encoded.generated_at().seconds() > max_timestamp_seconds ||
        encoded.generated_at().nanos() < 0 || encoded.generated_at().nanos() >= 1'000'000'000) {
        throw std::runtime_error("Proof metadata has an invalid generation timestamp");
    }

    proof_metadata value;
    value.prover_version = encoded.prover_version();
    value.program_hash = digest_from_proto(encoded.program_hash());
    value.packing_size = encoded.packing_size();
    value.codeword_size = encoded.codeword_size();
    value.sample_size = encoded.sample_size();
    value.security_level = encoded.security_level();
    validate_metadata(value);
    return value;
}

std::vector<size_t> compute_sibling_positions(const std::vector<uint32_t>& leaf_indices,
                                              size_t total_count) {
    std::vector<size_t> positions;
    std::unordered_set<size_t> known(leaf_indices.begin(), leaf_indices.end());

    size_t start = total_count / 2u;
    size_t end = total_count;
    while (start > 0u) {
        std::unordered_set<size_t> upper_level;
        for (size_t i = start; i < end; i += 2u) {
            const size_t local_left = i - start;
            const size_t local_right = local_left + 1u;
            const size_t local_parent = local_left / 2u;
            const bool knows_left = known.contains(local_left);
            const bool knows_right = known.contains(local_right);

            if (knows_left && knows_right) {
                upper_level.insert(local_parent);
            } else if (knows_right) {
                positions.push_back(i);
                upper_level.insert(local_parent);
            } else if (knows_left) {
                positions.push_back(i + 1u);
                upper_level.insert(local_parent);
            }
        }

        known = std::move(upper_level);
        start = (start - 1u) / 2u;
        end = (end - 1u) / 2u;
    }
    return positions;
}

void validate_decommitment(const decommitment& value, const proof_metadata& proof_metadata) {
    const size_t expected_tree_size =
        std::bit_ceil(static_cast<size_t>(proof_metadata.codeword_size)) * 2u - 1u;
    if (value.size() != expected_tree_size) {
        throw std::runtime_error("Merkle tree size does not match proof metadata");
    }

    const auto& indices = value.known_index();
    if (indices.size() != proof_metadata.sample_size) {
        throw std::runtime_error("Merkle sample count does not match proof metadata");
    }
    if (!std::ranges::is_sorted(indices) ||
        std::adjacent_find(indices.begin(), indices.end()) != indices.end() ||
        std::ranges::any_of(indices, [&proof_metadata](uint32_t index) {
            return index >= proof_metadata.codeword_size;
        })) {
        throw std::runtime_error("Proof has invalid Merkle sampling indices");
    }
}

void decommitment_to_proto(ligero::common::v1::MerkleDecommitment* out, const decommitment& value,
                           const digest& root) {
    out->set_algorithm(ligero::common::v1::HASH_ALGORITHM_SHA256);
    digest_to_proto(out->mutable_root(), root);
    out->set_tree_size(static_cast<uint64_t>(value.size()));
    for (uint32_t index : value.known_index()) {
        out->add_leaf_indices(index);
    }

    auto positions = compute_sibling_positions(value.known_index(), value.size());
    std::ranges::sort(positions);
    for (size_t position : positions) {
        auto* node = out->add_sibling_nodes();
        node->set_position(static_cast<uint64_t>(position));
        digest_to_proto(node->mutable_hash(), value[position]);
    }
}

void decommitment_from_proto(decommitment& out, digest& root,
                             const ligero::common::v1::MerkleDecommitment& encoded,
                             size_t total_count) {
    if (encoded.algorithm() != ligero::common::v1::HASH_ALGORITHM_SHA256 || !encoded.has_root() ||
        encoded.tree_size() != static_cast<uint64_t>(total_count)) {
        throw std::runtime_error("Proof has invalid Merkle metadata");
    }
    root = digest_from_proto(encoded.root());

    std::vector<uint32_t> known_indices;
    known_indices.reserve(static_cast<size_t>(encoded.leaf_indices_size()));
    for (uint32_t index : encoded.leaf_indices()) {
        known_indices.push_back(index);
    }
    out = decommitment(total_count, known_indices);

    auto positions = compute_sibling_positions(known_indices, total_count);
    std::ranges::sort(positions);
    if (positions.size() != static_cast<size_t>(encoded.sibling_nodes_size())) {
        throw std::runtime_error("Proof has the wrong number of Merkle sibling nodes");
    }
    for (size_t i = 0; i < positions.size(); ++i) {
        const auto& node = encoded.sibling_nodes(static_cast<int>(i));
        if (node.position() != static_cast<uint64_t>(positions[i]) || !node.has_hash()) {
            throw std::runtime_error("Proof has a non-canonical Merkle sibling node");
        }
        out.insert(positions[i], digest_from_proto(node.hash()));
    }
}

void validate_codeword(const std::vector<uint32_t>& limbs, const proof_metadata& proof_metadata,
                       std::string_view name) {
    const size_t expected_limbs =
        static_cast<size_t>(proof_metadata.codeword_size) * field_element_limb_count;
    if (limbs.size() != expected_limbs) {
        throw std::runtime_error(std::string(name) + " has the wrong codeword size");
    }
}

void validate_classic(const classic_proof& value) {
    validate_metadata(value.metadata);
    validate_decommitment(value.payload.decommitment, value.metadata);
    validate_codeword(value.payload.encoded_code_limbs, value.metadata, "Code test");
    validate_codeword(value.payload.encoded_linear_limbs, value.metadata, "Linear test");
    validate_codeword(value.payload.encoded_quadratic_limbs, value.metadata, "Quadratic test");

    const size_t sampled_row_width =
        static_cast<size_t>(value.metadata.sample_size) * field_element_limb_count;
    if (value.payload.sampled_data.size() % sampled_row_width != 0u) {
        throw std::runtime_error("Classic sampled data has an invalid size");
    }
}

ligero::v1::PreprocessingRowTag to_proto_tag(core::preprocessing::sampled_row_tag tag) {
    using enum core::preprocessing::sampled_row_tag;
    switch (tag) {
    case stage0_preprocessing_matrix:
        return ligero::v1::PREPROCESSING_ROW_TAG_STAGE0_MATRIX;
    case stage1_linear_witness:
        return ligero::v1::PREPROCESSING_ROW_TAG_STAGE1_LINEAR_WITNESS;
    case stage1_quadratic_witness:
        return ligero::v1::PREPROCESSING_ROW_TAG_STAGE1_QUADRATIC_WITNESS;
    case stage2_linear_randomness:
        return ligero::v1::PREPROCESSING_ROW_TAG_STAGE2_LINEAR_RANDOMNESS;
    case stage2_quadratic_randomness:
        return ligero::v1::PREPROCESSING_ROW_TAG_STAGE2_QUADRATIC_RANDOMNESS;
    case stage3_preprocessing_powers:
        return ligero::v1::PREPROCESSING_ROW_TAG_STAGE3_POWERS;
    case stage4_lookup:
        return ligero::v1::PREPROCESSING_ROW_TAG_STAGE4_LOOKUP;
    case invalid:
        break;
    }
    throw std::runtime_error("Cannot serialize an untagged preprocessing row");
}

core::preprocessing::sampled_row_tag tag_from_proto(ligero::v1::PreprocessingRowTag encoded) {
    using enum core::preprocessing::sampled_row_tag;
    switch (encoded) {
    case ligero::v1::PREPROCESSING_ROW_TAG_STAGE0_MATRIX:
        return stage0_preprocessing_matrix;
    case ligero::v1::PREPROCESSING_ROW_TAG_STAGE1_LINEAR_WITNESS:
        return stage1_linear_witness;
    case ligero::v1::PREPROCESSING_ROW_TAG_STAGE1_QUADRATIC_WITNESS:
        return stage1_quadratic_witness;
    case ligero::v1::PREPROCESSING_ROW_TAG_STAGE2_LINEAR_RANDOMNESS:
        return stage2_linear_randomness;
    case ligero::v1::PREPROCESSING_ROW_TAG_STAGE2_QUADRATIC_RANDOMNESS:
        return stage2_quadratic_randomness;
    case ligero::v1::PREPROCESSING_ROW_TAG_STAGE3_POWERS:
        return stage3_preprocessing_powers;
    case ligero::v1::PREPROCESSING_ROW_TAG_STAGE4_LOOKUP:
        return stage4_lookup;
    case ligero::v1::PREPROCESSING_ROW_TAG_UNSPECIFIED:
        break;
    }
    throw std::runtime_error("Proof contains an unknown preprocessing row tag");
}

bool tag_belongs_to_stage(core::preprocessing::sampled_row_tag tag, size_t stage) {
    using enum core::preprocessing::sampled_row_tag;
    switch (stage) {
    case 0:
        return tag == stage0_preprocessing_matrix;
    case 1:
        return tag == stage1_linear_witness || tag == stage1_quadratic_witness;
    case 2:
        return tag == stage2_linear_randomness || tag == stage2_quadratic_randomness;
    case 3:
        return tag == stage3_preprocessing_powers;
    case 4:
        return tag == stage4_lookup;
    default:
        return false;
    }
}

void validate_stage(const decommitment& opening,
                    const std::vector<core::preprocessing::sampled_row>& rows, size_t stage,
                    const proof_metadata& proof_metadata) {
    validate_decommitment(opening, proof_metadata);
    for (const auto& row : rows) {
        if (!tag_belongs_to_stage(row.tag, stage)) {
            throw std::runtime_error("Sampled row tag does not belong to stage " +
                                     std::to_string(stage));
        }
        const size_t expected_limbs = core::preprocessing::sampled_row_field_count(row.tag) *
                                      proof_metadata.sample_size * field_element_limb_count;
        if (row.flattened_limbs.size() != expected_limbs) {
            throw std::runtime_error("Sampled row payload has the wrong size for stage " +
                                     std::to_string(stage));
        }
    }
}

void validate_preprocessing(const preprocessing_proof& value) {
    validate_metadata(value.metadata);
    const auto& payload = value.payload;
    validate_stage(payload.stage0_decommit, payload.sampled_stage0_rows_, 0u, value.metadata);
    validate_stage(payload.stage1_decommit, payload.sampled_stage1_rows_, 1u, value.metadata);
    validate_stage(payload.stage2_decommit, payload.sampled_stage2_rows_, 2u, value.metadata);
    validate_stage(payload.stage3_decommit, payload.sampled_stage3_rows_, 3u, value.metadata);
    validate_stage(payload.stage4_decommit, payload.sampled_stage4_rows_, 4u, value.metadata);

    const auto& sampling_indices = payload.stage0_decommit.known_index();
    if (payload.stage1_decommit.known_index() != sampling_indices ||
        payload.stage2_decommit.known_index() != sampling_indices ||
        payload.stage3_decommit.known_index() != sampling_indices ||
        payload.stage4_decommit.known_index() != sampling_indices) {
        throw std::runtime_error("Preprocessing stages use different sampling indices");
    }

    validate_codeword(payload.host_encoded_lookup_lhs_accumulator_, value.metadata,
                      "Lookup LHS accumulator");
    validate_codeword(payload.host_encoded_lookup_rhs_accumulator_, value.metadata,
                      "Lookup RHS accumulator");
    validate_codeword(payload.host_encoded_code_test_, value.metadata, "Code test");
    validate_codeword(payload.host_encoded_linear_test_, value.metadata, "Linear test");
    validate_codeword(payload.host_encoded_quadratic_test_, value.metadata, "Quadratic test");
    validate_codeword(payload.host_encoded_randomness_fingerprint_witness_term_, value.metadata,
                      "Witness fingerprint term");
    validate_codeword(payload.host_encoded_randomness_fingerprint_preprocessing_term_,
                      value.metadata, "Preprocessing fingerprint term");
}

void sampled_rows_to_proto(
    google::protobuf::RepeatedPtrField<ligero::v1::PreprocessingSampledRow>* out,
    const std::vector<core::preprocessing::sampled_row>& rows) {
    out->Reserve(static_cast<int>(rows.size()));
    for (const auto& row : rows) {
        auto* encoded = out->Add();
        encoded->set_tag(to_proto_tag(row.tag));
        u32_vector_to_proto(encoded->mutable_flattened_limbs(), row.flattened_limbs);
    }
}

std::vector<core::preprocessing::sampled_row> sampled_rows_from_proto(
    const google::protobuf::RepeatedPtrField<ligero::v1::PreprocessingSampledRow>& encoded) {
    std::vector<core::preprocessing::sampled_row> rows;
    rows.reserve(static_cast<size_t>(encoded.size()));
    for (const auto& encoded_row : encoded) {
        auto& row = rows.emplace_back();
        row.tag = tag_from_proto(encoded_row.tag());
        row.flattened_limbs = u32_vector_from_proto(encoded_row.flattened_limbs());
    }
    return rows;
}

void stage_to_proto(ligero::v1::PreprocessingStageOpening* out, const digest& root,
                    const decommitment& opening,
                    const std::vector<core::preprocessing::sampled_row>& rows) {
    decommitment_to_proto(out->mutable_merkle_tree(), opening, root);
    sampled_rows_to_proto(out->mutable_sampled_rows(), rows);
}

void stage_from_proto(digest& root, decommitment& opening,
                      std::vector<core::preprocessing::sampled_row>& rows,
                      const ligero::v1::PreprocessingStageOpening& encoded,
                      size_t total_tree_size) {
    if (!encoded.has_merkle_tree()) {
        throw std::runtime_error("Preprocessing stage has no Merkle opening");
    }
    decommitment_from_proto(opening, root, encoded.merkle_tree(), total_tree_size);
    rows = sampled_rows_from_proto(encoded.sampled_rows());
}

ligero::v1::ProofEnvelope parse_envelope(std::string_view data) {
    if (data.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        throw std::runtime_error("Proof envelope is too large");
    }

    ligero::v1::ProofEnvelope envelope;
    if (!envelope.ParseFromArray(data.data(), static_cast<int>(data.size()))) {
        throw std::runtime_error("Failed to parse protobuf proof envelope");
    }
    if (!envelope.has_metadata()) {
        throw std::runtime_error("Proof envelope has no metadata");
    }
    return envelope;
}

std::string serialize_envelope(const ligero::v1::ProofEnvelope& envelope) {
    std::string data;
    if (!envelope.SerializeToString(&data)) {
        throw std::runtime_error("Failed to serialize protobuf proof envelope");
    }
    return data;
}

classic_proof classic_from_proto(const ligero::v1::ProofEnvelope& envelope) {
    classic_proof result;
    result.metadata =
        metadata_from_proto(envelope.metadata(), ligero::common::v1::PROOF_TYPE_CLASSIC);
    const auto& encoded = envelope.classic();
    if (!encoded.has_merkle_tree()) {
        throw std::runtime_error("Classic proof has no Merkle opening");
    }

    const size_t total_tree_size =
        std::bit_ceil(static_cast<size_t>(result.metadata.codeword_size)) * 2u - 1u;
    decommitment_from_proto(result.payload.decommitment, result.payload.merkle_root,
                            encoded.merkle_tree(), total_tree_size);
    result.payload.encoded_code_limbs = u32_vector_from_proto(encoded.encoded_code());
    result.payload.encoded_linear_limbs = u32_vector_from_proto(encoded.encoded_linear());
    result.payload.encoded_quadratic_limbs = u32_vector_from_proto(encoded.encoded_quadratic());
    result.payload.sampled_data = u32_vector_from_proto(encoded.sampled_data());
    validate_classic(result);
    return result;
}

preprocessing_proof preprocessing_from_proto(const ligero::v1::ProofEnvelope& envelope) {
    preprocessing_proof result;
    result.metadata =
        metadata_from_proto(envelope.metadata(), ligero::common::v1::PROOF_TYPE_PREPROCESSING);
    const auto& encoded = envelope.preprocessing();
    if (!encoded.has_stage0() || !encoded.has_stage1() || !encoded.has_stage2() ||
        !encoded.has_stage3() || !encoded.has_stage4()) {
        throw std::runtime_error("Preprocessing proof is missing a stage opening");
    }

    const size_t total_tree_size =
        std::bit_ceil(static_cast<size_t>(result.metadata.codeword_size)) * 2u - 1u;
    auto& payload = result.payload;
    stage_from_proto(payload.stage0_root, payload.stage0_decommit, payload.sampled_stage0_rows_,
                     encoded.stage0(), total_tree_size);
    stage_from_proto(payload.stage1_root, payload.stage1_decommit, payload.sampled_stage1_rows_,
                     encoded.stage1(), total_tree_size);
    stage_from_proto(payload.stage2_root, payload.stage2_decommit, payload.sampled_stage2_rows_,
                     encoded.stage2(), total_tree_size);
    stage_from_proto(payload.stage3_root, payload.stage3_decommit, payload.sampled_stage3_rows_,
                     encoded.stage3(), total_tree_size);
    stage_from_proto(payload.stage4_root, payload.stage4_decommit, payload.sampled_stage4_rows_,
                     encoded.stage4(), total_tree_size);

    if (encoded.instance_sum().values_size() != static_cast<int>(payload.instance_sum.size())) {
        throw std::runtime_error("Preprocessing instance sum has the wrong size");
    }
    for (size_t i = 0; i < payload.instance_sum.size(); ++i) {
        payload.instance_sum[i] = encoded.instance_sum().values(static_cast<int>(i));
    }

    payload.host_encoded_lookup_lhs_accumulator_ =
        u32_vector_from_proto(encoded.encoded_lookup_lhs_accumulator());
    payload.host_encoded_lookup_rhs_accumulator_ =
        u32_vector_from_proto(encoded.encoded_lookup_rhs_accumulator());
    payload.host_encoded_code_test_ = u32_vector_from_proto(encoded.encoded_code_test());
    payload.host_encoded_linear_test_ = u32_vector_from_proto(encoded.encoded_linear_test());
    payload.host_encoded_quadratic_test_ = u32_vector_from_proto(encoded.encoded_quadratic_test());
    payload.host_encoded_randomness_fingerprint_witness_term_ =
        u32_vector_from_proto(encoded.encoded_randomness_fingerprint_witness_term());
    payload.host_encoded_randomness_fingerprint_preprocessing_term_ =
        u32_vector_from_proto(encoded.encoded_randomness_fingerprint_preprocessing_term());
    validate_preprocessing(result);
    return result;
}

} // namespace

std::string serialize(const classic_proof& value) {
    validate_classic(value);

    ligero::v1::ProofEnvelope envelope;
    metadata_to_proto(envelope.mutable_metadata(), value.metadata,
                      ligero::common::v1::PROOF_TYPE_CLASSIC);
    auto* encoded = envelope.mutable_classic();
    decommitment_to_proto(encoded->mutable_merkle_tree(), value.payload.decommitment,
                          value.payload.merkle_root);
    u32_vector_to_proto(encoded->mutable_encoded_code(), value.payload.encoded_code_limbs);
    u32_vector_to_proto(encoded->mutable_encoded_linear(), value.payload.encoded_linear_limbs);
    u32_vector_to_proto(encoded->mutable_encoded_quadratic(),
                        value.payload.encoded_quadratic_limbs);
    u32_vector_to_proto(encoded->mutable_sampled_data(), value.payload.sampled_data);
    return serialize_envelope(envelope);
}

std::string serialize(const preprocessing_proof& value) {
    validate_preprocessing(value);

    ligero::v1::ProofEnvelope envelope;
    metadata_to_proto(envelope.mutable_metadata(), value.metadata,
                      ligero::common::v1::PROOF_TYPE_PREPROCESSING);
    auto* encoded = envelope.mutable_preprocessing();
    const auto& payload = value.payload;
    stage_to_proto(encoded->mutable_stage0(), payload.stage0_root, payload.stage0_decommit,
                   payload.sampled_stage0_rows_);
    stage_to_proto(encoded->mutable_stage1(), payload.stage1_root, payload.stage1_decommit,
                   payload.sampled_stage1_rows_);
    stage_to_proto(encoded->mutable_stage2(), payload.stage2_root, payload.stage2_decommit,
                   payload.sampled_stage2_rows_);
    stage_to_proto(encoded->mutable_stage3(), payload.stage3_root, payload.stage3_decommit,
                   payload.sampled_stage3_rows_);
    stage_to_proto(encoded->mutable_stage4(), payload.stage4_root, payload.stage4_decommit,
                   payload.sampled_stage4_rows_);

    auto* instance_sum = encoded->mutable_instance_sum()->mutable_values();
    instance_sum->Reserve(static_cast<int>(payload.instance_sum.size()));
    for (uint32_t limb : payload.instance_sum) {
        instance_sum->Add(limb);
    }

    u32_vector_to_proto(encoded->mutable_encoded_lookup_lhs_accumulator(),
                        payload.host_encoded_lookup_lhs_accumulator_);
    u32_vector_to_proto(encoded->mutable_encoded_lookup_rhs_accumulator(),
                        payload.host_encoded_lookup_rhs_accumulator_);
    u32_vector_to_proto(encoded->mutable_encoded_code_test(), payload.host_encoded_code_test_);
    u32_vector_to_proto(encoded->mutable_encoded_linear_test(), payload.host_encoded_linear_test_);
    u32_vector_to_proto(encoded->mutable_encoded_quadratic_test(),
                        payload.host_encoded_quadratic_test_);
    u32_vector_to_proto(encoded->mutable_encoded_randomness_fingerprint_witness_term(),
                        payload.host_encoded_randomness_fingerprint_witness_term_);
    u32_vector_to_proto(encoded->mutable_encoded_randomness_fingerprint_preprocessing_term(),
                        payload.host_encoded_randomness_fingerprint_preprocessing_term_);
    return serialize_envelope(envelope);
}

std::string serialize(const proof& value) {
    return std::visit([](const auto& concrete) { return serialize(concrete); }, value);
}

proof deserialize(std::string_view data) {
    auto envelope = parse_envelope(data);
    switch (envelope.payload_case()) {
    case ligero::v1::ProofEnvelope::kClassic:
        return classic_from_proto(envelope);
    case ligero::v1::ProofEnvelope::kPreprocessing:
        return preprocessing_from_proto(envelope);
    case ligero::v1::ProofEnvelope::PAYLOAD_NOT_SET:
        throw std::runtime_error("Proof envelope has no supported payload");
    }
    throw std::runtime_error("Proof envelope has an unknown payload");
}

} // namespace ligero::serialization

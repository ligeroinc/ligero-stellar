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

#include <algorithm>
#include <bit>
#include <filesystem>
#include <fstream>
#include <numeric>
#include <ranges>
#include <sstream>

#include <boost/iostreams/filter/gzip.hpp>
#include <boost/iostreams/filtering_stream.hpp>

#include <ligetron/core/preprocessing/transcript.hpp>
#include <ligetron/core/preprocessing/verifier_backend.hpp>
#include <ligetron/ff/bn254fr.hpp>
#include <ligetron/ntt/reed_solomon.hpp>
#include <ligetron/ntt/root_of_unity.hpp>
#include <ligetron/serialization/proof.hpp>

#include <params.hpp>
#include <util/csprng.hpp>
#include <util/log.hpp>
#include <util/portable_sample.hpp>
#include <zkp/common.hpp>

namespace fs = std::filesystem;
namespace io = boost::iostreams;
namespace preproc = ligero::core::preprocessing;

using field = ligero::ff::bn254fr;

namespace {

using transcript_type = preproc::transcript<ligero::vm::params::hasher>;
using transcript_domain = transcript_type::domain;
using transcript_random_engine = ligero::vm::mpz_random_engine;
using challenge_generator =
    ligero::vm::field_random_generator<field, transcript_random_engine>;

std::vector<uint32_t> generate_sampling_indices(const transcript_type& transcript,
                                                uint32_t codeword_size,
                                                uint32_t sample_size) {
    if (sample_size == 0u || sample_size >= codeword_size) {
        throw std::invalid_argument("Invalid preprocessing sampling parameters");
    }

    std::vector<uint32_t> candidates(codeword_size);
    std::iota(candidates.begin(), candidates.end(), 0u);
    std::vector<uint32_t> indices;
    indices.reserve(sample_size);
    transcript_random_engine randomness(transcript.state());
    ligero::vm::portable_sample(candidates.begin(), candidates.end(),
                                std::back_inserter(indices), sample_size,
                                randomness);
    std::ranges::sort(indices);
    return indices;
}

ligero::serialization::preprocessing_proof read_proof(const fs::path& path) {
    std::ifstream proof_file(path, std::ios::in | std::ios::binary);
    if (!proof_file) {
        throw std::runtime_error(std::format("Could not read proof file \"{}\"", path.string()));
    }

    std::stringstream compressed;
    compressed << proof_file.rdbuf();
    io::filtering_istream gzip_in;
    gzip_in.push(io::gzip_decompressor());
    gzip_in.push(compressed);
    const std::string serialized{std::istreambuf_iterator<char>(gzip_in),
                                 std::istreambuf_iterator<char>()};
    auto decoded = ligero::serialization::deserialize(serialized);
    auto* preprocessing = std::get_if<ligero::serialization::preprocessing_proof>(&decoded);
    if (preprocessing == nullptr) {
        throw std::runtime_error("Proof file does not contain a preprocessing proof");
    }
    return std::move(*preprocessing);
}

} // namespace

int main(int argc, const char* argv[]) {
    std::cout << std::format("ligero-preprocessing-verifier v{}.{}.{}+{}.{}",
                             LIGETRON_VERSION_MAJOR, LIGETRON_VERSION_MINOR, LIGETRON_VERSION_PATCH,
                             LIGETRON_GIT_BRANCH, LIGETRON_GIT_COMMIT_HASH)
              << std::endl;

    if (argc > 2) {
        std::cerr << "Usage: " << argv[0] << " [proof-file]" << std::endl;
        return EXIT_FAILURE;
    }

    try {
        const fs::path proof_name = argc == 2 ? argv[1] : "proof_data.gz";
        auto proof_data = read_proof(proof_name);
        const auto& metadata = proof_data.metadata;
        if (metadata.sample_size != ligero::vm::params::sample_size ||
            metadata.security_level != ligero::vm::params::security_level) {
            throw std::runtime_error("Proof uses unsupported verification parameters");
        }
        const uint32_t plaintext_size = metadata.packing_size - metadata.sample_size;
        std::cout << "packing: " << plaintext_size << ", padding: " << metadata.packing_size
                  << ", encoding: " << metadata.codeword_size << std::endl;

        transcript_type transcript(transcript_domain{"ligetron.preprocessing.v1"});
        transcript << transcript_domain{"public statement"}
                   << metadata.program_hash
                   << metadata.packing_size
                   << metadata.codeword_size
                   << metadata.sample_size
                   << metadata.security_level;

        transcript << transcript_domain{"stage 0 commitment"}
                   << proof_data.payload.stage0_root
                   << transcript_domain{"stage 1 commitment"}
                   << proof_data.payload.stage1_root;
        challenge_generator evaluation_randomness(transcript.state());
        const field evaluation_challenge = evaluation_randomness();

        transcript << transcript_domain{"stage 2 commitment"}
                   << proof_data.payload.stage2_root
                   << proof_data.payload.instance_sum;
        challenge_generator column_randomness(transcript.state());
        const field column_challenge = column_randomness();

        transcript << transcript_domain{"stage 3 commitment"}
                   << proof_data.payload.stage3_root;
        challenge_generator lookup_randomness(transcript.state());
        const preproc::lookup_randomness lookup_challenges{
            .r = evaluation_challenge,
            .s = column_challenge,
            .X = lookup_randomness(),
            .A = lookup_randomness(),
            .B = lookup_randomness(),
            .C = lookup_randomness(),
            .D = lookup_randomness(),
        };

        transcript << transcript_domain{"stage 4 commitment"}
                   << proof_data.payload.stage4_root;
        challenge_generator constraint_randomness(transcript.state());
        const field constraint_challenge = constraint_randomness();

        transcript << transcript_domain{"stage 5 derived rows"}
                   << proof_data.payload.host_encoded_lookup_lhs_accumulator_
                   << proof_data.payload.host_encoded_lookup_rhs_accumulator_
                   << proof_data.payload.host_encoded_code_test_
                   << proof_data.payload.host_encoded_linear_test_
                   << proof_data.payload.host_encoded_quadratic_test_
                   << proof_data.payload.host_encoded_randomness_fingerprint_witness_term_
                   << proof_data.payload.host_encoded_randomness_fingerprint_preprocessing_term_;
        const auto sampling_indices = generate_sampling_indices(
            transcript, metadata.codeword_size, metadata.sample_size);
        if (proof_data.payload.stage0_decommit.known_index() != sampling_indices) {
            throw std::runtime_error(
                "Proof openings do not use the transcript-derived sampling indices");
        }

        const uint32_t message_log2 = std::countr_zero(metadata.packing_size);
        const uint32_t codeword_log2 = std::countr_zero(metadata.codeword_size);
        if (message_log2 > ligero::ff::bn254::message_root.order_log2() ||
            codeword_log2 > ligero::ff::bn254::codeword_root.order_log2()) {
            throw std::runtime_error("Proof dimensions exceed the supported NTT domain");
        }
        ligero::ntt::reed_solomon<field> encoder(ligero::ff::bn254::message_root, message_log2,
                                                 ligero::ff::bn254::codeword_root, codeword_log2);

        std::cout << "=============== Start Verify ===============" << std::endl;
        bool verified = false;
        {
            auto timer = ligero::vm::make_timer("verifier");
            preproc::verifier_backend<field> verifier(encoder, lookup_challenges.s,
                                                      constraint_challenge, sampling_indices,
                                                      std::move(proof_data.payload));
            verified = verifier.verify();
        }

        LIGERO_LOG_DEBUG << "verify result: " << verified;
        ligero::vm::show_timer();
        return verified ? EXIT_SUCCESS : EXIT_FAILURE;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << std::endl;
        std::cerr << "Verification failed, exiting" << std::endl;
        return EXIT_FAILURE;
    }
}

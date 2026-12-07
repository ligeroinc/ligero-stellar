
#include <algorithm>
#include <array>
#include <bit>
#include <filesystem>
#include <fstream>
#include <ios>
#include <limits>
#include <numeric>
#include <params.hpp>
#include <random>
#include <ranges>
#include <unordered_set>

#include <boost/algorithm/hex.hpp>
#include <boost/iostreams/filter/gzip.hpp>
#include <boost/iostreams/filtering_stream.hpp>
#include <nlohmann/json.hpp>
#include <util/log.hpp>
#include <wabt/binary-reader-ir.h>
#include <wabt/binary-reader.h>
#include <wabt/error-formatter.h>
#include <wabt/wast-parser.h>

#include <ligetron/core/preprocessing/backend.hpp>
#include <ligetron/core/preprocessing/transcript.hpp>

#include <ligetron/ff/bn254fr.hpp>
#include <ligetron/ntt/root_of_unity.hpp>
#include <ligetron/serialization/proof.hpp>
#include <ligetron/vm/wasm/engine.hpp>
#include <ligetron/vm/wasm/execution_context.hpp>
#include <ligetron/vm/wasm/interpreter.hpp>
#include <ligetron/vm/wasm/plugins/env_plugin.hpp>
#include <ligetron/vm/wasm/plugins/wasip1_plugin.hpp>
#include <ligetron/vm/wasm/types.hpp>

#include <zkp/common.hpp>
#include <zkp/merkle_tree.hpp>
#include <util/csprng.hpp>
#include <util/portable_sample.hpp>

using json = nlohmann::json;

using namespace ligero;
using namespace ligero::vm;
using namespace ligero::core;

namespace fr      = ligero::ff::bn254;
namespace io      = boost::iostreams;
namespace fs      = std::filesystem;
namespace preproc = ligero::core::preprocessing;

using field = ligero::ff::bn254fr;

constexpr bool enable_RAM = false;

namespace {

using transcript_type = preproc::transcript<params::hasher>;
using transcript_domain = transcript_type::domain;
using transcript_random_engine = mpz_random_engine;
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
    portable_sample(candidates.begin(), candidates.end(), std::back_inserter(indices),
                    sample_size, randomness);
    std::ranges::sort(indices);
    return indices;
}

} // namespace

int main(int argc, const char *argv[]) {
    const std::string ligero_version_string =
        std::format("ligero-preprocessing-prover v{}.{}.{}+{}.{}",
                    LIGETRON_VERSION_MAJOR,
                    LIGETRON_VERSION_MINOR,
                    LIGETRON_VERSION_PATCH,
                    LIGETRON_GIT_BRANCH,
                    LIGETRON_GIT_COMMIT_HASH);
    std::cout << ligero_version_string << std::endl;

    std::vector<std::vector<uint8_t>> input_args;
    std::string shader_path;
    std::string proof_name = "proof_data.gz";

    if (argc < 2) {
        std::cerr << "Error: No JSON input provided" << std::endl;
        exit(EXIT_FAILURE);
    }

    std::string_view jstr = argv[1];
    json jconfig;

    try {
        jconfig = json::parse(jstr);
    } catch (json::exception& e) {
        std::cerr << e.what() << std::endl;
        exit(EXIT_FAILURE);
    }

    uint64_t k = params::default_row_size;
    uint64_t l = params::default_packing_size;
    uint64_t n = params::default_encoding_size;

    if (jconfig.contains("packing")) {
        k = jconfig["packing"].template get<uint64_t>();
    }
    if (k > std::numeric_limits<uint32_t>::max() / 4u ||
        k <= params::sample_size || !std::has_single_bit(k)) {
        std::cerr << "Error: packing must be a power of two greater than the sample size"
                  << std::endl;
        return EXIT_FAILURE;
    }
    l = k - params::sample_size;
    n = 4u * k;
    std::cout << "packing: " << l << ", padding: " << k << ", encoding: " << n
              << std::endl;

    if (jconfig.contains("shader-path")) {
        shader_path = jconfig["shader-path"].template get<std::string>();
    }

    size_t gpu_threads = k;
    if (jconfig.contains("gpu-threads")) {
        gpu_threads = jconfig["gpu-threads"].template get<size_t>();
    }
    if (gpu_threads == 0u) {
        std::cerr << "Error: gpu-threads must be greater than zero" << std::endl;
        return EXIT_FAILURE;
    }

    {
        const std::string arg0("Ligero");
        input_args.emplace_back((uint8_t *)arg0.c_str(),
                                (uint8_t *)arg0.c_str() + arg0.size() + 1);
    }

    if (jconfig.contains("args")) {
        for (const auto& arg : jconfig["args"]) {
            std::cout << "args: " << arg.dump() << std::endl;

            if (arg.contains("i64")) {
                const uint64_t value = static_cast<uint64_t>(
                    arg["i64"].template get<int64_t>());
                auto& encoded = input_args.emplace_back(sizeof(value));
                for (size_t i = 0; i < encoded.size(); ++i) {
                    encoded[i] = static_cast<uint8_t>(value >> (8u * i));
                }
            } else if (arg.contains("str")) {
                auto str = arg["str"].template get<std::string>();
                input_args.emplace_back((uint8_t *)str.c_str(),
                                        (uint8_t *)str.c_str() + str.size() +
                                            1);
            } else if (arg.contains("hex")) {
                std::vector<uint8_t> hex_vec;
                auto hex_str = arg["hex"].template get<std::string>();

                // Remove leading "0x"
                if (hex_str.starts_with("0x")) {
                    hex_str = hex_str.substr(2);
                }

                if (hex_str.size() % 2 == 1) {
                    hex_str.insert(hex_str.begin(), '0');
                }
                boost::algorithm::unhex(hex_str.c_str(),
                                        std::back_inserter(hex_vec));
                input_args.emplace_back(std::move(hex_vec));
            } else {
                std::cerr << "Error: Invalid args type: " << arg.dump()
                          << std::endl;
                exit(EXIT_FAILURE);
            }
        }
    }

    std::vector<uint32_t> private_indices;
    if (jconfig.contains("private-indices")) {
        const auto configured_indices =
            jconfig["private-indices"].template get<std::vector<int64_t>>();
        private_indices.reserve(configured_indices.size());
        for (int64_t index : configured_indices) {
            if (index < 0 || static_cast<uint64_t>(index) >= input_args.size()) {
                std::cerr << "Error: private input index is outside the argument list"
                          << std::endl;
                return EXIT_FAILURE;
            }
            private_indices.push_back(static_cast<uint32_t>(index));
        }
        std::ranges::sort(private_indices);
        if (std::ranges::adjacent_find(private_indices) != private_indices.end()) {
            std::cerr << "Error: private input indices must be unique" << std::endl;
            return EXIT_FAILURE;
        }
    }
    const std::unordered_set<int> indices_set(private_indices.begin(), private_indices.end());

    fs::path program_name;
    if (jconfig.contains("program")) {
        program_name = jconfig["program"].template get<std::string>();
    }
    if (program_name.empty()) {
        std::cerr << "Error: No program provided" << std::endl;
        return EXIT_FAILURE;
    }

    // Reading and parsing the wasm file

    params::hasher::digest program_hash;
    std::unique_ptr<wabt::Module> wabt_module{new wabt::Module{}};
    {
        std::vector<uint8_t> program_data;
        wabt::Result read_result =
            wabt::ReadFile(program_name.c_str(), &program_data);

        if (wabt::Failed(read_result)) {
            std::cerr << std::format("Error: Could not read from file \"{}\"",
                                     program_name.c_str())
                      << std::endl;
            exit(EXIT_FAILURE);
        }

        wabt::Features wabt_features;
        wabt::Result parsing_result;
        wabt::Errors parsing_errors;
        if (program_name.extension() == ".wat" ||
            program_name.extension() == ".wast") {
            std::unique_ptr<wabt::WastLexer> lexer =
                wabt::WastLexer::CreateBufferLexer(program_name.c_str(),
                                                   program_data.data(),
                                                   program_data.size(),
                                                   &parsing_errors);

            wabt::WastParseOptions parse_wast_options(wabt_features);
            parsing_result = wabt::ParseWatModule(lexer.get(),
                                                  &wabt_module,
                                                  &parsing_errors,
                                                  &parse_wast_options);
        } else {
            parsing_result = wabt::ReadBinaryIr(program_name.c_str(),
                                                program_data.data(),
                                                program_data.size(),
                                                wabt::ReadBinaryOptions{},
                                                &parsing_errors,
                                                wabt_module.get());
        }

        if (wabt::Failed(parsing_result)) {
            auto err_msg = wabt::FormatErrorsToString(
                parsing_errors, wabt::Location::Type::Binary);
            std::cerr << std::format("wabt: {}", err_msg)
                      << std::format(
                             "Error: Failed to parse WASM module \"{}\"",
                             program_name.c_str())
                      << std::endl;
            exit(EXIT_FAILURE);
        }

        program_hash = zkp::hash<params::hasher>(
            zkp::byte_view{program_data.data(), program_data.size()});
    }

    const uint32_t message_degree_log2  = fr::message_root.order_log2();
    const uint32_t codeword_degree_log2 = fr::codeword_root.order_log2();

    const uint32_t k_log2 = std::countr_zero(k);
    const uint32_t n_log2 = std::countr_zero(n);
    if (k_log2 > message_degree_log2 || k_log2 + 1u > message_degree_log2 ||
        n_log2 > codeword_degree_log2) {
        std::cerr << "Error: packing exceeds the supported NTT domain" << std::endl;
        return EXIT_FAILURE;
    }

    const uint32_t omega_k_2exp  = message_degree_log2 - k_log2;
    const uint32_t omega_2k_2exp = message_degree_log2 - (k_log2 + 1u);
    const uint32_t omega_n_2exp  = codeword_degree_log2 - n_log2;

    auto omega_k  = fr::message_root.pow_2exp(omega_k_2exp);
    auto omega_2k = fr::message_root.pow_2exp(omega_2k_2exp);
    auto omega_n  = fr::codeword_root.pow_2exp(omega_n_2exp);

    webgpu_context executor;
    executor.webgpu_init(gpu_threads, shader_path);
    executor.ntt_init(l,
                      k,
                      n,
                      field::modulus(),
                      omega_k.data(),
                      omega_2k.data(),
                      omega_n.data());

    std::array<unsigned char, 32> encoding_random_seed;
    std::mt19937 mask_randomness(std::random_device{}());
    std::ranges::generate(encoding_random_seed, [&mask_randomness] {
        return static_cast<unsigned char>(mask_randomness());
    });

    transcript_type transcript(transcript_domain{"ligetron.preprocessing.v1"});
    transcript << transcript_domain{"public statement"}
               << program_hash
               << static_cast<uint32_t>(k)
               << static_cast<uint32_t>(n)
               << static_cast<uint32_t>(params::sample_size)
               << static_cast<uint32_t>(params::security_level);

    std::cout << "=== Start ===" << std::endl;

    preproc::proof prover_proof;

    std::vector<typename params::hasher::digest> stage0_data;
    {
        using stage0_type =
            wire_manager<preproc::backend<field, preproc::backend_stage::stage0>>;

        wasm::engine<stage0_type> stage0(executor, stage0_data);
        wasm::execution_context& exec_ctx = stage0.context();

        wasm::interpreter<decltype(stage0)> interp(stage0);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage0.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<wasm::plugins::env_plugin<decltype(stage0)>>(stage0));

        auto timer = make_timer("stage0");
        interp.call_main();
    }

    zkp::merkle_tree<params::hasher> stage0_tree;
    stage0_tree = std::move(stage0_data);
    auto stage0_root = stage0_tree.root();

    zkp::show_hash(stage0_root);
    transcript << transcript_domain{"stage 0 commitment"} << stage0_root;

    // --------------------------------------------------

    std::vector<typename params::hasher::digest> stage1_data;
    {
        using stage1_type =
            wire_manager<preproc::backend<field, preproc::backend_stage::stage1>>;

        wasm::engine<stage1_type> stage1(
            executor, encoding_random_seed, stage1_data);
        wasm::execution_context& exec_ctx = stage1.context();

        wasm::interpreter<decltype(stage1)> interp(stage1);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage1.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<wasm::plugins::env_plugin<decltype(stage1)>>(
                stage1));

        auto timer = make_timer("stage1");
        interp.call_main();
    }
    std::cout << "done" << std::endl;

    zkp::merkle_tree<params::hasher> stage1_tree;
    stage1_tree      = std::move(stage1_data);
    auto stage1_root = stage1_tree.root();

    zkp::show_hash(stage1_root);

    transcript << transcript_domain{"stage 1 commitment"} << stage1_root;
    challenge_generator evaluation_randomness(transcript.state());
    const field evaluation_challenge = evaluation_randomness();

    // --------------------------------------------------

    std::vector<typename params::hasher::digest> stage2_data;
    {
        using stage2_type =
            wire_manager<preproc::backend<field, preproc::backend_stage::stage2>>;

        wasm::engine<stage2_type> stage2(executor, evaluation_challenge, stage2_data,
                                         prover_proof);
        wasm::execution_context& exec_ctx = stage2.context();

        wasm::interpreter<decltype(stage2)> interp(stage2);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage2.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<wasm::plugins::env_plugin<decltype(stage2)>>(
                stage2));

        auto timer = make_timer("stage2");
        interp.call_main();
    }

    zkp::merkle_tree<params::hasher> stage2_tree;
    stage2_tree      = std::move(stage2_data);
    auto stage2_root = stage2_tree.root();

    zkp::show_hash(stage2_root);

    transcript << transcript_domain{"stage 2 commitment"}
               << stage2_root
               << prover_proof.instance_sum;
    challenge_generator column_randomness(transcript.state());
    const field column_challenge = column_randomness();

    // --------------------------------------------------

    std::vector<typename params::hasher::digest> stage3_data;
    {
        using stage3_type =
            wire_manager<preproc::backend<field, preproc::backend_stage::stage3>>;

        wasm::engine<stage3_type> stage3(
            executor, evaluation_challenge, column_challenge, stage3_data);
        wasm::execution_context& exec_ctx = stage3.context();

        wasm::interpreter<decltype(stage3)> interp(stage3);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage3.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<wasm::plugins::env_plugin<decltype(stage3)>>(
                stage3));

        auto timer = make_timer("stage3");
        interp.call_main();
    }

    zkp::merkle_tree<params::hasher> stage3_tree;
    stage3_tree      = std::move(stage3_data);
    auto stage3_root = stage3_tree.root();

    zkp::show_hash(stage3_root);

    // --------------------------------------------------

    transcript << transcript_domain{"stage 3 commitment"} << stage3_root;
    challenge_generator lookup_randomness(transcript.state());
    const preproc::lookup_randomness lookup_rand{
        .r = evaluation_challenge,
        .s = column_challenge,
        .X = lookup_randomness(),
        .A = lookup_randomness(),
        .B = lookup_randomness(),
        .C = lookup_randomness(),
        .D = lookup_randomness(),
    };
    std::vector<typename params::hasher::digest> stage4_data;
    {
        using stage4_type =
            wire_manager<preproc::backend<field, preproc::backend_stage::stage4>>;

        wasm::engine<stage4_type> stage4(executor, lookup_rand, stage4_data, prover_proof);
        wasm::execution_context& exec_ctx = stage4.context();

        wasm::interpreter<decltype(stage4)> interp(stage4);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage4.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<wasm::plugins::env_plugin<decltype(stage4)>>(
                stage4));

        auto timer = make_timer("stage4");
        interp.call_main();
    }

    zkp::merkle_tree<params::hasher> stage4_tree;
    stage4_tree      = std::move(stage4_data);
    auto stage4_root = stage4_tree.root();

    zkp::show_hash(stage4_root);

    transcript << transcript_domain{"stage 4 commitment"} << stage4_root;
    challenge_generator constraint_randomness(transcript.state());
    const field rho = constraint_randomness();

    // --------------------------------------------------

    using stage5_type =
        wire_manager<preproc::backend<field, preproc::backend_stage::stage5>>;
    {
        wasm::engine<stage5_type> stage5(
            executor, encoding_random_seed, lookup_rand, rho, prover_proof);
        wasm::execution_context& exec_ctx = stage5.context();

        wasm::interpreter<decltype(stage5)> interp(stage5);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage5.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<wasm::plugins::env_plugin<decltype(stage5)>>(
                stage5));

        auto timer = make_timer("stage5");
        interp.call_main();
    }

    // --------------------------------------------------
    transcript << transcript_domain{"stage 5 derived rows"}
               << prover_proof.host_encoded_lookup_lhs_accumulator_
               << prover_proof.host_encoded_lookup_rhs_accumulator_
               << prover_proof.host_encoded_code_test_
               << prover_proof.host_encoded_linear_test_
               << prover_proof.host_encoded_quadratic_test_
               << prover_proof.host_encoded_randomness_fingerprint_witness_term_
               << prover_proof.host_encoded_randomness_fingerprint_preprocessing_term_;
    const std::vector<uint32_t> sampling_index =
        generate_sampling_indices(transcript, static_cast<uint32_t>(n),
                                  static_cast<uint32_t>(params::sample_size));

    {
        using stage6_type =
            wire_manager<preproc::backend<field, preproc::backend_stage::stage6>>;

        wasm::engine<stage6_type> stage6(executor, encoding_random_seed, lookup_rand, rho,
                                         sampling_index, prover_proof);
        wasm::execution_context& exec_ctx = stage6.context();

        wasm::interpreter<decltype(stage6)> interp(stage6);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage6.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<wasm::plugins::env_plugin<decltype(stage6)>>(
                stage6));

        auto timer = make_timer("stage6");
        interp.call_main();
    }

    prover_proof.stage0_root = stage0_root;
    prover_proof.stage1_root = stage1_root;
    prover_proof.stage2_root = stage2_root;
    prover_proof.stage3_root = stage3_root;
    prover_proof.stage4_root = stage4_root;

    prover_proof.stage0_decommit = stage0_tree.decommit(sampling_index);
    prover_proof.stage1_decommit = stage1_tree.decommit(sampling_index);
    prover_proof.stage2_decommit = stage2_tree.decommit(sampling_index);
    prover_proof.stage3_decommit = stage3_tree.decommit(sampling_index);
    prover_proof.stage4_decommit = stage4_tree.decommit(sampling_index);

    serialization::preprocessing_proof proof_output;
    proof_output.metadata.prover_version =
        std::format("{}.{}.{}", LIGETRON_VERSION_MAJOR, LIGETRON_VERSION_MINOR,
                    LIGETRON_VERSION_PATCH);
    proof_output.metadata.program_hash = program_hash;
    proof_output.metadata.packing_size = static_cast<uint32_t>(k);
    proof_output.metadata.codeword_size = static_cast<uint32_t>(n);
    proof_output.metadata.sample_size = static_cast<uint32_t>(params::sample_size);
    proof_output.metadata.security_level = params::security_level;
    proof_output.payload = std::move(prover_proof);

    try {
        const std::string serialized = serialization::serialize(proof_output);
        std::ofstream proof_file(
            proof_name, std::ios::out | std::ios::binary | std::ios::trunc);
        if (!proof_file) {
            throw std::runtime_error(
                std::format("Could not write proof file \"{}\"", proof_name));
        }
        // Stream compression to disk instead of retaining a second complete
        // copy of large proofs in memory.
        {
            io::filtering_ostream gzip_out;
            gzip_out.push(io::gzip_compressor(io::gzip_params(6)));
            gzip_out.push(proof_file);
            gzip_out.write(serialized.data(),
                           static_cast<std::streamsize>(serialized.size()));
        }
        if (!proof_file) {
            throw std::runtime_error(
                std::format("Failed while writing proof file \"{}\"", proof_name));
        }
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << std::endl;
        return EXIT_FAILURE;
    }

    std::cout << "Proof written to " << proof_name << std::endl;
    show_timer();

    return EXIT_SUCCESS;
}

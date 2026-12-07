
#include <algorithm>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <ios>
#include <random>
#include <sstream>
#include <unordered_set>

#include <ligetron/ff/bn254fr.hpp>
#include <ligetron/ntt/root_of_unity.hpp>
#include <ligetron/vm/wasm/engine.hpp>
#include <ligetron/vm/wasm/execution_context.hpp>
#include <ligetron/vm/wasm/interpreter.hpp>
#include <ligetron/vm/wasm/plugins/env_plugin.hpp>
#include <ligetron/vm/wasm/plugins/wasip1_plugin.hpp>
#include <ligetron/vm/wasm/types.hpp>

#include <ligetron/core/classic/stage1_webgpu_backend.hpp>
#include <ligetron/core/classic/stage2_webgpu_backend.hpp>
#include <ligetron/core/classic/stage3_webgpu_backend.hpp>

#include <zkp/merkle_tree.hpp>

#include <util/boost/portable_binary_oarchive.hpp>
#include <util/portable_sample.hpp>

#include <boost/algorithm/hex.hpp>
#include <boost/iostreams/device/back_inserter.hpp>
#include <boost/iostreams/filter/gzip.hpp>
#include <boost/iostreams/filtering_stream.hpp>
#include <nlohmann/json.hpp>

#include <wabt/binary-reader-ir.h>
#include <wabt/binary-reader.h>
#include <wabt/error-formatter.h>
#include <wabt/wast-parser.h>

using json = nlohmann::json;

using namespace ligero;
using namespace ligero::vm;
using namespace ligero::core;

namespace fr = ligero::ff::bn254;
namespace io = boost::iostreams;
namespace fs = std::filesystem;

using field = ligero::ff::bn254fr;

constexpr bool enable_RAM = false;

int main(int argc, const char *argv[]) {
    const std::string ligero_version_string =
        std::format("ligero-prover v{}.{}.{}+{}.{}",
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
        uint64_t packing = jconfig["packing"];

        k = packing;
        l = k - params::sample_size;
        n = 4 * k;
    }
    std::cout << "packing: " << l << ", padding: " << k << ", encoding: " << n
              << std::endl;

    if (jconfig.contains("shader-path")) {
        shader_path = jconfig["shader-path"].template get<std::string>();
    }

    size_t gpu_threads = k;
    if (jconfig.contains("gpu-threads")) {
        gpu_threads = jconfig["gpu-threads"].template get<size_t>();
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
                auto i = arg["i64"].template get<int64_t>();
                input_args.emplace_back((uint8_t *)&i,
                                        (uint8_t *)&i + sizeof(int64_t));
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

    std::unordered_set<int> indices_set;
    if (jconfig.contains("private-indices")) {
        indices_set =
            jconfig["private-indices"].template get<std::unordered_set<int>>();
    }

    fs::path program_name;
    if (jconfig.contains("program")) {
        program_name = jconfig["program"].template get<std::string>();
    }

    // Reading and parsing the wasm file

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
    }

    const uint32_t message_degree_log2  = fr::message_root.order_log2();
    const uint32_t codeword_degree_log2 = fr::codeword_root.order_log2();

    const uint32_t omega_k_2exp  = message_degree_log2 - std::log2(k);
    const uint32_t omega_2k_2exp = message_degree_log2 - std::log2(2 * k);
    const uint32_t omega_n_2exp  = codeword_degree_log2 - std::log2(n);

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

    std::random_device rd;
    std::mt19937 rand(rd());

    std::array<unsigned char, 32> encoding_random_seed;
    std::generate(encoding_random_seed.begin(),
                  encoding_random_seed.end(),
                  [&rand] { return rand(); });

    // Initialize output stream
    // --------------------------------------------------
    std::ofstream proof_file(
        proof_name, std::ios::out | std::ios::binary | std::ios::trunc);

    if (!proof_file) {
        std::cerr << std::format("Error: Could not write to file \"{}\"",
                                 proof_name)
                  << std::endl;
        exit(EXIT_FAILURE);
    }
    constexpr int gzip_compression_level = 6;
    io::filtering_ostream proof_stream;
    proof_stream.push(
        io::gzip_compressor(io::gzip_params(gzip_compression_level)));
    proof_stream.push(proof_file);
    portable_binary_oarchive oa(proof_stream);

    std::cout << "=== Start ===" << std::endl;

    classic::stage1_data_sink<typename params::hasher::digest> stage1_data;
    {
        using stage1_type =
            wire_manager<classic::stage1_webgpu_backend<ff::bn254fr>>;

        wasm::engine<stage1_type> stage1(
            executor, encoding_random_seed, stage1_data);
        wasm::execution_context& exec_ctx = stage1.context();

        wasm::interpreter<wasm::engine<stage1_type>> interp(stage1);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage1.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<
                wasm::plugins::env_plugin<wasm::engine<stage1_type>>>(stage1));

        interp.call_main();

        std::cout << "done" << std::endl;
    }

    zkp::merkle_tree<params::hasher> tree;
    tree             = stage1_data.digests;
    auto stage1_root = tree.root();
    oa << stage1_root;

    // ---- stage 2 ---
    std::array<unsigned char, sizeof(stage1_root)> random_seed;
    std::copy(stage1_root.begin(), stage1_root.end(), random_seed.data());

    classic::stage2_data_sink stage2_sink;
    {
        using stage2_type =
            wire_manager<classic::stage2_webgpu_backend<ff::bn254fr>>;

        wasm::engine<stage2_type> stage2(
            executor, encoding_random_seed, random_seed, stage2_sink);
        wasm::execution_context& exec_ctx = stage2.context();

        wasm::interpreter<wasm::engine<stage2_type>> interp(stage2);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage2.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<
                wasm::plugins::env_plugin<wasm::engine<stage2_type>>>(stage2));

        interp.call_main();

        std::cout << "done" << std::endl;
    }

    std::cout
        << std::format("Code Test:      {}\n", stage2_sink.is_codeword_valid)
        << std::format("Linear Test:    {}\n", stage2_sink.is_linear_valid)
        << std::format("Quadratic Test: {}", stage2_sink.is_quadratic_valid)
        << std::endl;

    auto decommit = tree.decommit(stage2_sink.sample_index);

    oa << stage2_sink.sample_seed     // sampling seed
       << decommit                    // Merkle decommitment
       << stage2_sink.codeword_test   // code test
       << stage2_sink.linear_test     // linear test
       << stage2_sink.quadratic_test; // quadratic test

    // --------------------------------------------------

    using stage3_type = wire_manager<
        classic::stage3_webgpu_backend<ff::bn254fr, portable_binary_oarchive>>;

    {
        wasm::engine<stage3_type> stage3(
            executor, encoding_random_seed, oa, stage2_sink.sample_index);
        wasm::execution_context& exec_ctx = stage3.context();
        wasm::interpreter<wasm::engine<stage3_type>> interp(stage3);

        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            stage3.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<
                wasm::plugins::env_plugin<wasm::engine<stage3_type>>>(stage3));

        interp.call_main();

        std::cout << "done" << std::endl;
    }
}

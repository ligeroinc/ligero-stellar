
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

#include <ligetron/core/classic/types.hpp>
#include <ligetron/core/classic/verifier_webgpu_backend.hpp>
#include <zkp/merkle_tree.hpp>

#include <util/boost/portable_binary_iarchive.hpp>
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
        k                = packing;
        l                = k - params::sample_size;
        n                = 4 * k;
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

    params::hasher::digest stage1_root;
    std::array<unsigned char, sizeof(stage1_root)> random_seed;
    std::array<uint32_t, 8> sample_seed;
    zkp::merkle_tree<params::hasher>::decommitment decommit;

    std::cout << "=== Start ===" << std::endl;

    using verifier_type = wire_manager<
        classic::verifier_webgpu_backend<ff::bn254fr,
                                         vm::zkp::sha256,
                                         drbg::aes_ctr_backend,
                                         portable_binary_iarchive>>;

    classic::verifier_data_sink sink;
    zkp::merkle_tree<params::hasher> tree;
    {
        std::ifstream proof_file(proof_name, std::ios::in | std::ios::binary);

        if (!proof_file) {
            std::cerr << std::format("Error: Could not read from file \"{}\"",
                                     proof_name)
                      << std::endl;
            exit(EXIT_FAILURE);
        }

        io::filtering_istream proof_stream;
        proof_stream.push(io::gzip_decompressor());
        proof_stream.push(proof_file);

        portable_binary_iarchive ia{proof_stream};

        ia >> stage1_root  // Merkle Root
            >> sample_seed // Sampling Seed
            >> decommit;   // Merkle Decommitment

        std::copy(stage1_root.begin(), stage1_root.end(), random_seed.data());

        wasm::engine<verifier_type> verifier(
            executor, ia, random_seed, sample_seed, sink);
        wasm::execution_context& exec_ctx = verifier.context();

        wasm::interpreter<wasm::engine<verifier_type>> interp(verifier);
        auto mod_inst = instantiate(interp, exec_ctx.store(), *wabt_module);
        exec_ctx.push_module(std::move(mod_inst));

        exec_ctx.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(
            verifier.context(), input_args, indices_set));
        exec_ctx.register_plugin(
            std::make_unique<
                wasm::plugins::env_plugin<wasm::engine<verifier_type>>>(
                verifier));

        interp.call_main();

        std::cout << "done" << std::endl;
    }
}

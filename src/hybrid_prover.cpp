#include "hybrid_app.hpp"

#include <random>
#include <csignal>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unordered_set>
#include <openssl/rand.h>
#include <wabt/binary-reader-ir.h>
#include <wabt/binary-reader.h>
#include <wabt/error-formatter.h>
#include <wabt/wast-parser.h>
#include <ligetron/core/hybrid/backend.hpp>
#include <ligetron/core/hybrid/arithmetic_circuit.hpp>
#include <ligetron/core/hybrid/detail/stage2.hpp>
#include <ligetron/core/hybrid/detail/column_encoding.hpp>
#include <ligetron/core/hybrid/detail/masked_columns.hpp>
#include <ligetron/core/hybrid/detail/gpu_poseidon.hpp>
#include <ligetron/core/hybrid/columns.hpp>
#include <ligetron/core/hybrid/detail/fused_tests.hpp>
#include <ligetron/core/hybrid/verifier.hpp>
#include <ligetron/vm/wasm/engine.hpp>
#include <ligetron/vm/wasm/interpreter.hpp>
#include <ligetron/vm/wasm/plugins/env_plugin.hpp>
#include <ligetron/vm/wasm/plugins/wasip1_plugin.hpp>

using namespace hybrid_app;
namespace wasm = ligero::vm::wasm;

namespace {

h::detail::gpu_poseidon::kernel_variant poseidon_kernel(const json& config) {
    const auto kernel=config.value("poseidon-gpu-kernel",std::string{"sparse"});
    if (kernel=="scalar") return h::detail::gpu_poseidon::kernel_variant::scalar;
    if (kernel=="cooperative") return h::detail::gpu_poseidon::kernel_variant::cooperative;
    if (kernel=="sparse") return h::detail::gpu_poseidon::kernel_variant::sparse;
    throw std::invalid_argument("poseidon-gpu-kernel must be scalar, cooperative, or sparse");
}

struct program {
    json config;
    fs::path path;
    std::unique_ptr<wabt::Module> module{new wabt::Module};
    std::vector<std::vector<uint8_t>> args{{'L','i','g','e','r','o',0}};
    std::unordered_set<int> private_indices;
    h::relation description;
    double prepare_seconds = 0;
    std::unique_ptr<h::arithmetic_circuit> arithmetic;
    std::vector<h::field_limbs> public_inputs;
    std::vector<uint8_t> witness;
    fs::path witness_path;

    static std::vector<h::field_limbs> parse_public(const json& input) {
        json values=input;
        if (values.is_string()) values=read_json(values.get<std::string>());
        if (values.is_object()) {
            if (values.size()!=1 || !values.contains("public_inputs"))
                throw std::runtime_error("Public input file requires only public_inputs");
            values=values.at("public_inputs");
        }
        if (!values.is_array()) throw std::runtime_error("Public inputs require an array of decimal strings");
        return h::arithmetic_circuit::public_values(values.get<std::vector<std::string>>());
    }

    double prepare_witness(const json* request=nullptr) {
        if (!arithmetic) {
            if (request && (request->contains("witness") || request->contains("public-inputs")))
                throw std::runtime_error("Witness replacement requires an arithmetic circuit");
            return 0;
        }
        const auto start=clock::now();
        auto next_path=witness_path;
        auto next_public=public_inputs;
        if (request && (request->contains("witness") || request->contains("public-inputs"))) {
            if (!request->contains("witness") || !request->contains("public-inputs"))
                throw std::runtime_error("Changing arithmetic input requires both witness and public-inputs");
            next_path=request->at("witness").get<std::string>();
            next_public=parse_public(request->at("public-inputs"));
        }
        if (next_path.empty()) throw std::runtime_error("Arithmetic proving requires a witness path");
        auto next_witness=arithmetic->read_witness(next_path,next_public);
        witness_path=std::move(next_path); public_inputs=std::move(next_public); witness=std::move(next_witness);
        return seconds(start);
    }

    json public_json() const {
        json values=json::array();
        for (const auto& limbs : public_inputs) values.push_back(decimal(h::validation::field<field>(limbs)));
        return values;
    }

    explicit program(const std::string& source) {
        const auto prepare_start = clock::now();
        config = source.starts_with('{') ? json::parse(source) : read_json(source);
        if (config.contains("circuit") && config.contains("program"))
            throw std::runtime_error("Select either an arithmetic circuit or a WASM program");
        path = config.at(config.contains("circuit") ? "circuit" : "program").get<std::string>();
        const uint64_t packing = config.value("packing", uint64_t{1024});
        if (packing > UINT32_MAX / 4u || !std::has_single_bit(packing) ||
            packing <= ligero::vm::params::sample_size)
            throw std::runtime_error("Invalid packing size");
        description.packing_size = packing;
        description.codeword_size = 4 * packing;
        description.sample_size = ligero::vm::params::sample_size;
        description.security_level = ligero::vm::params::security_level;
        configure_column_masking(config,description);
        (void)make_encoder(description);
        if (config.contains("circuit")) {
            if (config.value("hash",std::string{"poseidon1"})!="poseidon1")
                throw std::runtime_error("Reusable arithmetic public inputs require Poseidon1 columns protocol");
            config["hash"]="poseidon1";
            arithmetic=std::make_unique<h::arithmetic_circuit>(path);
            description.public_input_count=arithmetic->public_count();
            description.statement=json{{"arithmetic_format","LCIR0002"},
                {"field","bn254fr"},{"public_input_count",arithmetic->public_count()}}.dump();
            description.program_hash=h::poseidon_digest(h::poseidon1<field>::hash_bytes(
                h::poseidon1_domain::program,arithmetic->encoded));
            if (config.contains("public-inputs")) public_inputs=parse_public(config.at("public-inputs"));
            if (!public_inputs.empty() && public_inputs.size()!=arithmetic->public_count())
                throw std::runtime_error("Wrong arithmetic public input count");
            witness_path=config.value("witness",std::string{});
            prepare_seconds=seconds(prepare_start);
            return;
        }

        for (const auto& item : config.value("args", json::array())) {
            if (!item.is_object() || item.size() != 1)
                throw std::runtime_error("Each argument must have one type");
            std::vector<uint8_t> bytes;
            if (item.contains("str")) {
                const auto value = item.at("str").get<std::string>();
                bytes.assign(value.begin(), value.end());
                bytes.push_back(0);
            } else if (item.contains("i64")) {
                const auto value = static_cast<uint64_t>(item.at("i64").get<int64_t>());
                for (unsigned i = 0; i < 8; ++i) bytes.push_back(value >> (8 * i));
            } else if (item.contains("hex")) {
                auto value = item.at("hex").get<std::string>();
                if (value.starts_with("0x")) value.erase(0, 2);
                if (value.size() % 2) value.insert(value.begin(), '0');
                auto nibble = [](char c) -> uint8_t {
                    if (c >= '0' && c <= '9') return c - '0';
                    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                    throw std::runtime_error("Invalid hexadecimal argument");
                };
                for (size_t i = 0; i < value.size(); i += 2)
                    bytes.push_back((nibble(value[i]) << 4) | nibble(value[i+1]));
            } else throw std::runtime_error("Unsupported argument type");
            args.push_back(std::move(bytes));
        }
        auto private_list = config.value("private-indices", std::vector<int>{});
        for (int index : private_list) {
            if (index < 0 || size_t(index) >= args.size() || !private_indices.insert(index).second)
                throw std::runtime_error("Invalid private argument indices");
        }
        std::ranges::sort(private_list);
        json statement{{"args", json::array()}, {"private_indices", private_list}};
        for (size_t i = 0; i < args.size(); ++i) {
            if (private_indices.contains(i)) statement["args"].push_back({{"private_bytes", args[i].size()}});
            else statement["args"].push_back({{"public_bytes", args[i]}});
        }
        description.statement = statement.dump();

        std::vector<uint8_t> bytes;
        if (wabt::Failed(wabt::ReadFile(path.c_str(), &bytes)))
            throw std::runtime_error("Cannot read WASM program");
        if (config.value("hash",std::string{"sha256"})=="poseidon1")
            description.program_hash=h::poseidon_digest(h::poseidon1<field>::hash_bytes(h::poseidon1_domain::program,bytes));
        else description.program_hash = ligero::vm::zkp::hash<ligero::vm::zkp::sha256>(
            ligero::vm::zkp::byte_view(bytes));
        wabt::Errors errors;
        wabt::Result result;
        if (path.extension() == ".wat" || path.extension() == ".wast") {
            auto lexer = wabt::WastLexer::CreateBufferLexer(path.c_str(), bytes.data(), bytes.size(), &errors);
            wabt::WastParseOptions options(wabt::Features{});
            result = wabt::ParseWatModule(lexer.get(), &module, &errors, &options);
        } else {
            result = wabt::ReadBinaryIr(path.c_str(), bytes.data(), bytes.size(), wabt::ReadBinaryOptions{}, &errors, module.get());
        }
        if (wabt::Failed(result)) throw std::runtime_error("Cannot parse WASM program");
        prepare_seconds = seconds(prepare_start);
    }
};

template <h::stage Stage, typename... Args>
void execute(program& p, Args&&... args) {
    using manager = ligero::core::wire_manager<h::backend<field, Stage>>;
    if (p.arithmetic) {
        manager backend(std::forward<Args>(args)...);
        p.arithmetic->run(backend,p.witness,Stage==h::stage::extract);
        return;
    }
    wasm::engine<manager> engine(std::forward<Args>(args)...);
    auto& context = engine.context();
    wasm::interpreter<decltype(engine)> interpreter(engine);
    context.push_module(instantiate(interpreter, context.store(), *p.module));
    context.register_plugin(std::make_unique<wasm::plugins::wasip1_plugin>(context, p.args, p.private_indices));
    context.register_plugin(std::make_unique<wasm::plugins::env_plugin<decltype(engine)>>(engine));
    interpreter.call_main();
    engine.backend().finalize();
}

// Export the fixed relation without generating a key for the old r^T A s circuit.
// This also permits a different row packing for the column-fingerprint companion.
void extract(program& p, const fs::path& directory, uint32_t samples) {
    if (!samples || samples >= p.description.packing_size)
        throw std::runtime_error("Sample count must be positive and smaller than packing");
    if (fs::exists(directory / "matrix.tsv") || fs::exists(directory / "extraction.json") ||
        fs::exists(directory / "matrix.tsv.partial"))
        throw std::runtime_error("Extraction already exists; choose a new directory");
    fs::create_directories(directory);
    p.description.sample_size = samples;
    h::extraction_info info;
    const auto start = clock::now();
    execute<h::stage::extract>(p, p.description.packing_size - samples,
        p.description.packing_size, directory / "matrix.tsv", p.description.layout, info);
    write_json(directory / "extraction.json", {
        {"format", "ligetron-hybrid-matrix-extraction-v1"},
        {"packing_size", p.description.packing_size},
        {"codeword_size", p.description.codeword_size}, {"sample_size", samples},
        {"relation_rows", info.relation_rows}, {"columns", info.columns},
        {"raw_entries", info.entries}, {"layout", p.description.layout},
        {"statement", json::parse(p.description.statement)},
        {"program_hash",h::json_detail::digest_hex(p.description.program_hash)},
        {"public_input_count",p.description.public_input_count},
        {"arithmetic",p.arithmetic ? json{{"wire_count",p.arithmetic->wire_count},
            {"linear_equations",p.arithmetic->linear_equations},
            {"quadratic_equations",p.arithmetic->quadratic_equations}} : json{}},
        {"program", p.path.string()}, {"program_prepare_seconds", p.prepare_seconds},
        {"extract_seconds", seconds(start)}});
    std::cout << "Hybrid matrix extracted: " << directory / "matrix.tsv" << '\n';
}

void setup(program& p, const fs::path& directory, const fs::path& helper) {
    const auto start = clock::now();
    if (fs::exists(directory / "relation.json") || fs::exists(directory / "metadata.json"))
        throw std::runtime_error("Setup already exists; choose a new setup directory");
    fs::create_directories(directory);
    h::extraction_info info;
    const auto extract_start = clock::now();
    execute<h::stage::extract>(p, p.description.packing_size - p.description.sample_size,
        p.description.packing_size, directory / "matrix.tsv", p.description.layout, info);
    const double extract_seconds = seconds(extract_start);
    p.description.relation_rows = info.relation_rows;
    p.description.columns = info.columns;
    run_helper(helper, {"setup", "--matrix", (directory / "matrix.tsv").string(), "--out", directory.string()});
    auto metadata = read_json(directory / "metadata.json");
    if (metadata.at("relation_rows").get<uint32_t>() != info.relation_rows ||
        metadata.at("columns").get<uint32_t>() != info.columns)
        throw std::runtime_error("Extracted matrix dimensions disagree with Groth16 setup");
    p.description.matrix_digest = metadata.at("matrix_digest");
    p.description.vk_digest = metadata.at("vk_digest");
    p.description.id = relation_id(p.description);
    // Exercise the same validation used by the independent verifier before saving.
    const auto encoded = h::relation_to_json(p.description);
    (void)h::relation_from_json(encoded);
    write_json(directory / "relation.json", encoded);
    write_json(directory / "setup-metrics.json", {{"extract_seconds", extract_seconds},
        {"total_seconds", seconds(start)}, {"raw_entries", info.entries}, {"groth16", metadata}});
    std::cout << "Hybrid setup ready: " << p.description.id << '\n';
}

void columns_bind(program& p, const fs::path& directory, const fs::path& extraction) {
    const auto metadata = read_json(directory / "metadata.json");
    const auto extracted = read_json(extraction / "extraction.json");
    if (metadata.at("format") != "ligetron-hybrid-column-fingerprint-groth16-v1" ||
        extracted.at("statement").dump() != p.description.statement ||
        extracted.value("public_input_count",uint32_t{0}) != p.description.public_input_count ||
        (extracted.contains("program_hash") && extracted.at("program_hash") != h::json_detail::digest_hex(p.description.program_hash)) ||
        (p.arithmetic && !extracted.contains("program_hash")) ||
        metadata.at("packing") != p.description.packing_size ||
        extracted.at("packing_size") != metadata.at("packing") ||
        extracted.at("sample_size") != metadata.at("samples") ||
        extracted.at("columns") != metadata.at("columns") ||
        extracted.at("relation_rows") != metadata.at("relation_rows") ||
        metadata.value("coset_shift",std::string{}) != (p.description.masked_columns ? "5" : ""))
        throw std::runtime_error("Column extraction, setup, and config disagree");
    p.description.columns_protocol = true;
    p.description.hash = p.config.value("hash", std::string{"sha256"});
    p.description.sample_size = metadata.at("samples");
    p.description.relation_rows = metadata.at("relation_rows");
    p.description.columns = metadata.at("columns");
    p.description.layout = extracted.at("layout").get<std::vector<uint32_t>>();
    p.description.matrix_digest = metadata.at("matrix_digest");
    p.description.vk_digest = metadata.at("vk_digest");
    p.description.id = relation_id(p.description);
    auto encoded = h::relation_to_json(p.description);
    (void)h::relation_from_json(encoded);
    write_json(directory / "relation.json", encoded);
    write_json(directory / "column-source.json", {{"matrix", fs::absolute(extraction / "matrix.tsv").string()}});
    std::cout << "Column relation ready: " << p.description.id << '\n';
}

void columns_setup(program& p, const fs::path& directory, const fs::path& helper) {
    const auto start = clock::now();
    extract(p, directory, p.config.value("samples", uint32_t{72}));
    std::vector<std::string> arguments{"columns-setup", "--matrix", (directory / "matrix.tsv").string(),
        "--packing", std::to_string(p.description.packing_size), "--samples", std::to_string(p.description.sample_size),
        "--out", (directory / "companion").string()};
    if(p.description.masked_columns) arguments.insert(arguments.end(),{"--coset-shift","5"});
    run_helper(helper,std::move(arguments));
    // Keep the extraction separate from the authenticated companion artifacts.
    columns_bind(p, directory / "companion", directory);
    write_json(directory / "setup-metrics.json", {{"total_seconds", seconds(start)},
        {"extraction", read_json(directory / "extraction.json")},
        {"groth16", read_json(directory / "companion" / "metadata.json")}});
}

// A resident native prover retains only reusable relation/program/encoding state.
// Every request re-executes Stage 1 and all transcript-dependent work with a new
// seed. Its proof is intentionally missing the independently supplied companion.
struct columns_resident {
    program& p;
    h::relation rel;
    fs::path matrix_path;
    ligero::webgpu_context gpu;
    std::optional<h::detail::coefficient_matrix<field>> matrix;
    std::optional<h::detail::encoded_rows> cache1, cache2;
    std::optional<ligero::ntt::reed_solomon<field>> encoder;
    std::optional<h::detail::fused_tests_detail::program> fused_program;
    std::optional<h::detail::gpu_poseidon::program> poseidon_program;
    h::columns_transcript initial_transcript;
    json readiness;

    columns_resident(program& input, const fs::path& directory) : p(input) {
        const auto begin = clock::now();
        rel = load_relation(directory);
        if (!rel.columns_protocol || (rel.hash != "sha256" && rel.hash != "poseidon1"))
            throw std::runtime_error("Unsupported column protocol hash");
        if (rel.program_hash != p.description.program_hash || rel.statement != p.description.statement ||
            rel.packing_size != p.description.packing_size || rel.public_input_count != p.description.public_input_count ||
            rel.masked_columns != p.description.masked_columns || rel.coset_shift != p.description.coset_shift)
            throw std::runtime_error("Program, public statement, or input shape differs from trusted setup");
        matrix_path = p.config.contains("matrix") ? fs::path(p.config.at("matrix").get<std::string>()) :
            fs::path(read_json(directory / "column-source.json").at("matrix").get<std::string>());
        auto phase = clock::now();
        matrix.emplace(h::detail::coefficient_matrix<field>::load_tsv(matrix_path,rel.columns,rel.relation_rows));
        readiness["matrix_load_seconds"] = seconds(phase);
        readiness["matrix"] = {{"rows",uint64_t(rel.relation_rows)+1},{"columns",rel.columns},
            {"raw_entries",matrix->raw_entry_count()},{"stored_entries",matrix->stored_entry_count()},
            {"storage_bytes",matrix->storage_bytes()}};
        phase = clock::now();
        const auto k=rel.packing_size,n=rel.codeword_size;
        namespace bn=ligero::ff::bn254;
        const auto klog=std::countr_zero(k),nlog=std::countr_zero(n);
        const auto omega_k=bn::message_root.pow_2exp(bn::message_root.order_log2()-klog);
        const auto omega_2k=bn::message_root.pow_2exp(bn::message_root.order_log2()-klog-1);
        const auto omega_n=bn::codeword_root.pow_2exp(bn::codeword_root.order_log2()-nlog);
        gpu.webgpu_init(p.config.value("gpu-threads",k),p.config.value("shader-path",std::string{}));
        gpu.ntt_init(k-rel.sample_size,k,n,field::modulus(),omega_k.data(),omega_2k.data(),omega_n.data());
        if(rel.masked_columns) gpu.ntt_set_coset(mpz_class{5},field::modulus());
        cache1.emplace(gpu,rel.layout); cache2.emplace(gpu,rel.layout);
        encoder.emplace(make_encoder(rel));
        fused_program.emplace(gpu,p.config.value("shader-path",std::string{}));
        if (rel.hash=="poseidon1") {
            const auto backend=p.config.value("poseidon-backend",std::string{"gpu"});
            if (backend!="cpu" && backend!="gpu") throw std::invalid_argument("poseidon-backend must be cpu or gpu");
            if (backend=="gpu") poseidon_program.emplace(gpu,p.config.value("shader-path",std::string{}),
                p.config.value("poseidon-gpu-row-tile",size_t{16}),poseidon_kernel(p.config),
                p.config.value("poseidon-merkle-cpu-threshold",size_t{2048}));
            readiness["poseidon_backend"]=backend;
            if (poseidon_program) readiness["poseidon_gpu_kernel"]=p.config.value("poseidon-gpu-kernel",std::string{"sparse"});
        }
        // Compile the fixed-size sampler now; later calls only upload indices.
        gpu.sampling_init(std::vector<uint32_t>(ligero::vm::params::sample_size,0));
        initial_transcript=h::columns_statement_transcript(rel);
        readiness["gpu_encoder_init_seconds"] = seconds(phase);
        readiness["program_prepare_seconds"] = p.prepare_seconds;
        readiness["fixed_preprocessing_seconds"] = seconds(begin)+p.prepare_seconds;
        phase=clock::now();
        const auto warm = prove_native();
        const auto serialize_start=clock::now();
        {
            temporary_directory discarded;
            write_proof(discarded.path/"warmup.json.gz",warm.first);
        }
        readiness["warmup_serialization_seconds"] = seconds(serialize_start);
        readiness["discarded_warmup_seconds"] = seconds(phase);
        readiness["warmup_native_verified"] = warm.second.at("native_verified");
        readiness["startup_seconds"] = seconds(begin)+p.prepare_seconds;
        readiness["relation_id"] = rel.id;
        readiness["relation_schema"]=h::relation_to_json(rel).at("schema");
        readiness["masking"]=rel.masked_columns ? "coset3-v1" : "";
        readiness["coset_shift"]=rel.coset_shift;
        readiness["coset_verified"]=rel.masked_columns && gpu.has_encoding_coset();
        readiness["public_input_count"]=rel.public_input_count;
        readiness["hash"] = rel.hash;
        readiness["preloaded"] = true;
        readiness["encoded_cache_bytes"] = cache1->bytes()+cache2->bytes();
    }

    std::pair<h::proof,json> prove_native(const json* request=nullptr) {
        const auto online_start = clock::now();
        cache1->reset(); cache2->reset();
        json timings;
        timings["witness_load_validate_seconds"]=p.prepare_witness(request);
        std::array<unsigned char,32> seed;
        if (RAND_bytes(seed.data(),seed.size()) != 1) throw std::runtime_error("Cannot generate masking seed");
        h::proof proof; proof.columns_protocol = true; proof.masked_columns=rel.masked_columns; proof.relation_id = rel.id;
        proof.public_inputs=p.public_inputs;
        auto transcript = initial_transcript;
        auto phase = clock::now();
        h::columns_bind_public_inputs(transcript,rel,proof);
        timings["public_input_transcript_seconds"] = seconds(phase);
        phase = clock::now();
        std::vector<h::digest> leaves;
        const auto batch = p.config.value("encode-batch-rows",size_t{64});
        if (!batch || batch > 512) throw std::runtime_error("Column protocol needs encode-batch-rows 1..512");
        execute<h::stage::stage1>(p,gpu,seed,leaves,rel.layout,&*cache1,nullptr,batch,rel.hash=="poseidon1",rel.masked_columns);
        timings["stage1_witness_encode_seconds"] = seconds(phase);
        const auto mask_start=clock::now();
        std::optional<h::detail::column_masks<field>> masks;
        if(rel.masked_columns) masks.emplace(gpu,rel,make_encoder(rel));
        const auto original_rows=cache1->rows();
        std::vector<ligero::webgpu::buffer_view> committed_rows(original_rows.begin(),original_rows.end());
        if(masks) committed_rows=masks->committed_rows(original_rows);
        timings["stage1_mask_seconds"]=seconds(mask_start);
        ligero::vm::zkp::merkle_tree<ligero::vm::zkp::sha256> tree;
        h::poseidon_tree poseidon_tree;
        std::optional<h::detail::gpu_poseidon::result> gpu_tree;
        if (poseidon_program) {
            gpu_tree=poseidon_program->commit(committed_rows,rel.codeword_size);
            timings["stage1_column_hash_seconds"]=gpu_tree->column_seconds;
            // Tree readback is part of commitment construction, after both
            // GPU phases complete; no encoded witness matrix is downloaded.
            timings["stage1_merkle_seconds"]=gpu_tree->tree_seconds+gpu_tree->readback_seconds;
            timings["poseidon_gpu_tree_compute_seconds"]=gpu_tree->gpu_tree_seconds;
            timings["poseidon_cpu_tree_top_seconds"]=gpu_tree->cpu_top_seconds;
            timings["poseidon_cpu_tree_top_nodes"]=gpu_tree->cpu_top_nodes;
            timings["poseidon_gpu_tree_readback_seconds"]=gpu_tree->readback_seconds;
            timings["poseidon_gpu_tree_readback_bytes"]=gpu_tree->readback_bytes;
            timings["poseidon_gpu_column_dispatches"]=gpu_tree->column_dispatches;
            timings["poseidon_gpu_kernel"]=p.config.value("poseidon-gpu-kernel",std::string{"sparse"});
            proof.stage1_root=gpu_tree->root();
        } else if (rel.hash=="poseidon1") {
            const auto hash_start=clock::now();
            leaves=h::detail::poseidon_column_leaves(gpu,committed_rows);
            timings["stage1_column_hash_seconds"]=seconds(hash_start);
            const auto tree_start=clock::now(); poseidon_tree.assign(leaves);
            timings["stage1_merkle_seconds"]=seconds(tree_start); proof.stage1_root=poseidon_tree.root();
        } else { tree=std::move(leaves); proof.stage1_root=tree.root(); }
        if (rel.hash=="poseidon1") timings["poseidon_backend"]=poseidon_program ? "gpu" : "cpu";
        timings["stage1_seconds"] = seconds(phase);
        phase = clock::now();
        auto challenges = h::columns_bind_stage1<field>(transcript,proof);
        timings["stage1_challenges_seconds"] = seconds(phase);
        phase = clock::now();
        auto coefficients = matrix->evaluate(challenges.r,p.config.value("coefficient-threads",size_t{0}));
        proof.instance_sum = (coefficients[0]-h::columns_public_correction<field>(rel,proof,challenges.r)).export_limbs();
        timings["coefficient_evaluate_seconds"] = seconds(phase);
        phase = clock::now();
        h::detail::encode_coefficients<field>(gpu,coefficients,rel.layout,*cache2,batch);
        coefficients.clear(); coefficients.shrink_to_fit();
        timings["coefficient_encode_seconds"] = seconds(phase);
        phase = clock::now();
        h::detail::derive_fused_cached_rows<field>(gpu,challenges,rel.layout,cache1->rows(),cache2->rows(),proof,
            p.config.value("shader-path",std::string{}),32,true,&*fused_program);
        if(masks) masks->add_responses(proof);
        timings["derived_rows_seconds"] = seconds(phase);
        phase = clock::now();
        const auto indices = h::columns_bind_tests(transcript,rel,proof); proof.indices = indices;
        timings["test_rows_transcript_and_sampling_seconds"] = seconds(phase);
        phase = clock::now();
        auto opening_phase = clock::now();
        h::detail::sample_columns(gpu,*cache1,indices,true,proof.sampled_stage1_rows);
        h::detail::sample_columns(gpu,*cache2,indices,false,proof.sampled_stage2_rows);
        timings["column_sampling_seconds"] = seconds(opening_phase);
        opening_phase = clock::now();
        if(masks) masks->open(indices,proof);
        proof.stage1_decommit = gpu_tree ? gpu_tree->decommit(indices) :
            (rel.hash=="poseidon1" ? poseidon_tree.decommit(indices) : tree.decommit(indices));
        timings["merkle_decommit_seconds"] = seconds(opening_phase);
        opening_phase = clock::now();
        challenges.s = h::columns_bind_openings<field>(transcript,proof);
        timings["coefficient_opening_transcript_seconds"] = seconds(opening_phase);
        opening_phase = clock::now();
        const auto fingerprint = h::columns_fingerprint(rel,proof,challenges.s,challenges.r); proof.v = fingerprint.export_limbs();
        timings["fingerprint_seconds"] = seconds(opening_phase);
        timings["openings_and_fingerprint_seconds"] = seconds(phase);
        phase = clock::now();
        if (!h::verify_column_rows(*encoder,rel,challenges,indices,proof))
            throw std::runtime_error("Generated column Ligetron component failed self-verification");
        timings["ligetron_self_verify_seconds"] = seconds(phase);
        timings["witness_dependent_seconds_excluding_serialization"] = seconds(online_start);
        timings["witness_dependent_wall_seconds"] = timings["witness_dependent_seconds_excluding_serialization"];
        timings["encoded_cache_bytes"] = cache1->bytes()+cache2->bytes();
        timings["vm_passes"] = p.arithmetic ? json::array() : json::array({1});
        timings["arithmetic_replays"] = p.arithmetic ? 1 : 0;
        timings["committed_stages"] = {1};
        timings["r"] = decimal(challenges.r); timings["s"] = decimal(challenges.s); timings["f"] = decimal(fingerprint);
        timings["relation_id"] = rel.id;
        timings["preloaded"] = true;
        timings["native_verified"] = true;
        if (p.arithmetic) timings["public_inputs"]=p.public_json();
        return {std::move(proof),std::move(timings)};
    }
};

class native_listener {
public:
    explicit native_listener(const fs::path& path) : path_(path) {
        if (!path.is_absolute() || path.string().size() >= sizeof(sockaddr_un::sun_path))
            throw std::runtime_error("Native socket requires a short absolute path");
        if (fs::exists(path)) throw std::runtime_error("Native socket path already exists");
        fd_ = ::socket(AF_UNIX,SOCK_STREAM,0);
        if (fd_ < 0) throw std::runtime_error("Cannot create native prover socket");
        sockaddr_un address{}; address.sun_family=AF_UNIX;
        const auto text=path.string();
        std::copy(text.begin(),text.end(),address.sun_path);
        if (::bind(fd_,reinterpret_cast<sockaddr*>(&address),sizeof(address)) != 0) {
            ::close(fd_); fd_=-1;
            throw std::runtime_error("Cannot bind native prover socket");
        }
        if (::chmod(path.c_str(),0600) != 0 || ::listen(fd_,8) != 0) {
            ::close(fd_); fd_=-1; ::unlink(path.c_str());
            throw std::runtime_error("Cannot configure native prover socket");
        }
    }
    ~native_listener() { if(fd_>=0) ::close(fd_); ::unlink(path_.c_str()); }
    int accept() const {
        int connection;
        do { connection=::accept(fd_,nullptr,nullptr); } while(connection<0 && errno==EINTR);
        if(connection<0) throw std::runtime_error("Native prover accept failed");
        return connection;
    }
private:
    fs::path path_;
    int fd_=-1;
};

void columns_serve(program& p,const fs::path& directory,const fs::path& socket_path) {
    // Ignore clients disconnecting while a response is in flight.
    std::signal(SIGPIPE,SIG_IGN);
    columns_resident resident(p,directory);
    native_listener listener(socket_path);
    std::cout << "LIGETRON_NATIVE_READY " << resident.readiness.dump() << std::endl;
    bool stop=false;
    while(!stop) {
        const int connection=listener.accept();
        json response;
        try {
            std::string line;
            char character;
            while(true) {
                const auto n=::read(connection,&character,1);
                if(n<0 && errno==EINTR) continue;
                if(n!=1) throw std::runtime_error("Native request ended before newline");
                if(character=='\n') break;
                if(line.size()>=16384) throw std::runtime_error("Native request is too large");
                line.push_back(character);
            }
            const auto request=json::parse(line);
            const std::string command=request.at("command").get<std::string>();
            if(command=="ping") response={{"ok",true},{"ready",resident.readiness}};
            else if(command=="shutdown") { response={{"ok",true}}; stop=true; }
            else if(command=="prove") {
                const auto request_start=clock::now();
                const fs::path output=request.at("output").get<std::string>();
                if(!output.is_absolute() || !fs::is_directory(output.parent_path()) ||
                   fs::exists(output) || fs::exists(output.string()+".partial") ||
                   fs::exists(output.string()+".metrics.json"))
                    throw std::runtime_error("Native output must be a new absolute file in an existing directory");
                auto [proof,timings]=resident.prove_native(&request);
                const auto serialize_start=clock::now();
                write_proof(output,proof);
                timings["serialization_seconds"]=seconds(serialize_start);
                timings["proof_bytes"]=fs::file_size(output);
                timings["native_request_seconds"]=seconds(request_start);
                write_json(output.string()+".metrics.json",timings);
                response={{"ok",true},{"proof_path",output.string()},{"native_verified",true},
                    {"tuple",{{"r",timings.at("r")},{"s",timings.at("s")},{"f",timings.at("f")},
                              {"indices",proof.indices}}},{"metrics",std::move(timings)}};
                if (p.arithmetic) response["tuple"]["public_inputs"]=p.public_json();
            } else throw std::runtime_error("Unknown native prover command");
        } catch(const std::exception& error) {
            response={{"ok",false},{"error",error.what()}};
        }
        const auto bytes=response.dump()+"\n";
        size_t sent=0;
        while(sent<bytes.size()) {
            const auto count=::write(connection,bytes.data()+sent,bytes.size()-sent);
            if(count<0 && errno==EINTR) continue;
            if(count<=0) break;
            sent+=count;
        }
        ::close(connection);
    }
}

void columns_prove(program& p, const fs::path& directory, const fs::path& output, const fs::path& helper) {
    const auto process_start = clock::now();
    const auto rel = load_relation(directory);
    if (!rel.columns_protocol || (rel.hash != "sha256" && rel.hash != "poseidon1")) throw std::runtime_error("Unsupported column protocol hash");
    if (rel.program_hash != p.description.program_hash || rel.statement != p.description.statement ||
        rel.packing_size != p.description.packing_size || rel.public_input_count != p.description.public_input_count ||
            rel.masked_columns != p.description.masked_columns || rel.coset_shift != p.description.coset_shift)
        throw std::runtime_error("Program, public statement, or input shape differs from trusted setup");
    const fs::path matrix_path = p.config.contains("matrix") ? fs::path(p.config.at("matrix").get<std::string>()) :
        fs::path(read_json(directory / "column-source.json").at("matrix").get<std::string>());
    json timings;
    auto phase = clock::now();
    auto matrix = h::detail::coefficient_matrix<field>::load_tsv(matrix_path, rel.columns, rel.relation_rows);
    timings["witness_independent"]["matrix_load_seconds"] = seconds(phase);
    timings["matrix"] = {{"rows", uint64_t(rel.relation_rows)+1}, {"columns", rel.columns},
        {"raw_entries", matrix.raw_entry_count()}, {"stored_entries", matrix.stored_entry_count()},
        {"storage_bytes", matrix.storage_bytes()}};
    phase = clock::now();
    const auto k = rel.packing_size, n = rel.codeword_size;
    namespace bn = ligero::ff::bn254;
    const auto klog = std::countr_zero(k), nlog = std::countr_zero(n);
    auto omega_k = bn::message_root.pow_2exp(bn::message_root.order_log2()-klog);
    auto omega_2k = bn::message_root.pow_2exp(bn::message_root.order_log2()-klog-1);
    auto omega_n = bn::codeword_root.pow_2exp(bn::codeword_root.order_log2()-nlog);
    ligero::webgpu_context gpu;
    gpu.webgpu_init(p.config.value("gpu-threads",k),p.config.value("shader-path",std::string{}));
    gpu.ntt_init(k-rel.sample_size,k,n,field::modulus(),omega_k.data(),omega_2k.data(),omega_n.data());
    if(rel.masked_columns) gpu.ntt_set_coset(mpz_class{5},field::modulus());
    h::detail::encoded_rows cache1(gpu,rel.layout), cache2(gpu,rel.layout);
    auto encoder = make_encoder(rel);
    std::optional<h::detail::gpu_poseidon::program> poseidon_program;
    if (rel.hash=="poseidon1") {
        const auto backend=p.config.value("poseidon-backend",std::string{"gpu"});
        if (backend!="cpu" && backend!="gpu") throw std::invalid_argument("poseidon-backend must be cpu or gpu");
        if (backend=="gpu") poseidon_program.emplace(gpu,p.config.value("shader-path",std::string{}),
            p.config.value("poseidon-gpu-row-tile",size_t{16}),poseidon_kernel(p.config),
            p.config.value("poseidon-merkle-cpu-threshold",size_t{2048}));
    }
    timings["witness_independent"]["gpu_encoder_init_seconds"] = seconds(phase);
    const auto online_start = clock::now();
    timings["witness_load_validate_seconds"]=p.prepare_witness();
    std::array<unsigned char,32> seed;
    if (RAND_bytes(seed.data(),seed.size()) != 1) throw std::runtime_error("Cannot generate masking seed");
    h::proof proof; proof.columns_protocol = true; proof.masked_columns=rel.masked_columns; proof.relation_id = rel.id;
    proof.public_inputs=p.public_inputs;
    auto transcript = h::columns_statement_transcript(rel);
    h::columns_bind_public_inputs(transcript,rel,proof);
    phase = clock::now();
    std::vector<h::digest> leaves;
    const auto batch = p.config.value("encode-batch-rows",size_t{64});
    if (!batch || batch > 512) throw std::runtime_error("Column protocol needs encode-batch-rows 1..512");
    execute<h::stage::stage1>(p,gpu,seed,leaves,rel.layout,&cache1,nullptr,batch,rel.hash=="poseidon1",rel.masked_columns);
    timings["stage1_witness_encode_seconds"] = seconds(phase);
    const auto mask_start=clock::now();
    std::optional<h::detail::column_masks<field>> masks;
    if(rel.masked_columns) masks.emplace(gpu,rel,make_encoder(rel));
    const auto original_rows=cache1.rows();
    std::vector<ligero::webgpu::buffer_view> committed_rows(original_rows.begin(),original_rows.end());
    if(masks) committed_rows=masks->committed_rows(original_rows);
    timings["stage1_mask_seconds"]=seconds(mask_start);
    ligero::vm::zkp::merkle_tree<ligero::vm::zkp::sha256> tree;
    h::poseidon_tree poseidon_tree;
    std::optional<h::detail::gpu_poseidon::result> gpu_tree;
    if (poseidon_program) {
        gpu_tree=poseidon_program->commit(committed_rows,rel.codeword_size);
        timings["stage1_column_hash_seconds"]=gpu_tree->column_seconds;
        timings["stage1_merkle_seconds"]=gpu_tree->tree_seconds+gpu_tree->readback_seconds;
        timings["poseidon_gpu_tree_compute_seconds"]=gpu_tree->gpu_tree_seconds;
        timings["poseidon_cpu_tree_top_seconds"]=gpu_tree->cpu_top_seconds;
        timings["poseidon_cpu_tree_top_nodes"]=gpu_tree->cpu_top_nodes;
        timings["poseidon_gpu_tree_readback_seconds"]=gpu_tree->readback_seconds;
        timings["poseidon_gpu_tree_readback_bytes"]=gpu_tree->readback_bytes;
        timings["poseidon_gpu_column_dispatches"]=gpu_tree->column_dispatches;
        timings["poseidon_gpu_kernel"]=p.config.value("poseidon-gpu-kernel",std::string{"sparse"});
        proof.stage1_root=gpu_tree->root();
    } else if (rel.hash=="poseidon1") {
        const auto hash_start=clock::now();
        leaves=h::detail::poseidon_column_leaves(gpu,committed_rows);
        timings["stage1_column_hash_seconds"]=seconds(hash_start);
        const auto tree_start=clock::now(); poseidon_tree.assign(leaves);
        timings["stage1_merkle_seconds"]=seconds(tree_start); proof.stage1_root=poseidon_tree.root();
    } else { tree=std::move(leaves); proof.stage1_root=tree.root(); }
    if (rel.hash=="poseidon1") timings["poseidon_backend"]=poseidon_program ? "gpu" : "cpu";
    timings["stage1_seconds"] = seconds(phase);
    auto challenges = h::columns_bind_stage1<field>(transcript,proof);
    phase = clock::now();
    auto coefficients = matrix.evaluate(challenges.r,p.config.value("coefficient-threads",size_t{0}));
    proof.instance_sum = (coefficients[0]-h::columns_public_correction<field>(rel,proof,challenges.r)).export_limbs();
    timings["coefficient_evaluate_seconds"] = seconds(phase);
    phase = clock::now();
    h::detail::encode_coefficients<field>(gpu,coefficients,rel.layout,cache2,batch);
    coefficients.clear(); coefficients.shrink_to_fit();
    timings["coefficient_encode_seconds"] = seconds(phase);
    phase = clock::now();
    h::detail::derive_fused_cached_rows<field>(gpu,challenges,rel.layout,cache1.rows(),cache2.rows(),proof,
        p.config.value("shader-path",std::string{}),32,true);
    if(masks) masks->add_responses(proof);
    timings["derived_rows_seconds"] = seconds(phase);
    const auto indices = h::columns_bind_tests(transcript,rel,proof); proof.indices = indices;
    phase = clock::now();
    h::detail::sample_columns(gpu,cache1,indices,true,proof.sampled_stage1_rows);
    h::detail::sample_columns(gpu,cache2,indices,false,proof.sampled_stage2_rows);
    if(masks) masks->open(indices,proof);
    proof.stage1_decommit = gpu_tree ? gpu_tree->decommit(indices) :
        (rel.hash=="poseidon1" ? poseidon_tree.decommit(indices) : tree.decommit(indices));
    challenges.s = h::columns_bind_openings<field>(transcript,proof);
    const auto fingerprint = h::columns_fingerprint(rel,proof,challenges.s,challenges.r); proof.v = fingerprint.export_limbs();
    timings["openings_and_fingerprint_seconds"] = seconds(phase);
    phase = clock::now();
    if (!h::verify_column_rows(encoder,rel,challenges,indices,proof))
        throw std::runtime_error("Generated column Ligetron component failed self-verification");
    timings["ligetron_self_verify_seconds"] = seconds(phase);
    temporary_directory temporary;
    write_json(temporary.path / "indices.json",indices);
    std::vector<std::string> companion_arguments{
        "columns-prove","--artifacts",directory.string(),"--matrix",matrix_path.string(),
        "--r",decimal(challenges.r),"--s",decimal(challenges.s),"--f",decimal(fingerprint),
        "--indices",(temporary.path/"indices.json").string(),"--proof",(temporary.path/"proof.bin").string(),
        "--report",(temporary.path/"report.json").string()};
    if (p.arithmetic) {
        write_json(temporary.path/"public-inputs.json",p.public_json());
        companion_arguments.insert(companion_arguments.end(),
            {"--public-inputs",(temporary.path/"public-inputs.json").string()});
    }
    phase = clock::now();
    run_helper(helper,std::move(companion_arguments));
    timings["groth16_process_seconds"] = seconds(phase);
    timings["groth16"] = read_json(temporary.path/"report.json");
    proof.groth16 = read_bytes(temporary.path/"proof.bin",1024*1024);
    timings["witness_dependent_wall_seconds"] = seconds(online_start);
    // The helper's preload and serialization are reported separately. With the
    // resident worker, only IPC overhead remains outside its online counter.
    const auto& g = timings["groth16"];
    if (g.contains("runs") && !g["runs"].empty()) {
        const auto& run = g["runs"][0];
        const double helper_online = run.at("online_seconds_excluding_serialization");
        timings["witness_dependent_seconds_excluding_serialization"] =
            timings["witness_dependent_wall_seconds"].get<double>() - timings["groth16_process_seconds"].get<double>() + helper_online;
    }
    timings["encoded_cache_bytes"] = cache1.bytes()+cache2.bytes();
    timings["vm_passes"] = p.arithmetic ? json::array() : json::array({1});
    timings["arithmetic_replays"] = p.arithmetic ? 1 : 0;
    timings["committed_stages"] = {1};
    timings["r"] = decimal(challenges.r); timings["s"] = decimal(challenges.s); timings["f"] = decimal(fingerprint);
    timings["relation_id"] = rel.id;
    if (p.arithmetic) timings["public_inputs"]=p.public_json();
    phase = clock::now(); write_proof(output,proof);
    timings["serialization_seconds"] = seconds(phase); timings["total_process_seconds"] = seconds(process_start);
    timings["proof_bytes"] = fs::file_size(output);
    write_json(output.string()+".metrics.json",timings);
    std::cout << "Column hybrid proof written: " << output << '\n';
}

void prove(program& p, const fs::path& directory, const fs::path& output, const fs::path& helper) {
    const auto start = clock::now();
    const auto rel = load_relation(directory);
    if (rel.program_hash != p.description.program_hash || rel.statement != p.description.statement ||
        rel.packing_size != p.description.packing_size || rel.public_input_count != p.description.public_input_count ||
            rel.masked_columns != p.description.masked_columns || rel.coset_shift != p.description.coset_shift)
        throw std::runtime_error("Program, public statement, or input shape differs from trusted setup");
    const auto k = rel.packing_size, n = rel.codeword_size;
    const uint32_t klog = std::countr_zero(k), nlog = std::countr_zero(n);
    namespace bn = ligero::ff::bn254;
    auto omega_k = bn::message_root.pow_2exp(bn::message_root.order_log2() - klog);
    auto omega_2k = bn::message_root.pow_2exp(bn::message_root.order_log2() - klog - 1);
    auto omega_n = bn::codeword_root.pow_2exp(bn::codeword_root.order_log2() - nlog);
    ligero::webgpu_context gpu;
    gpu.webgpu_init(p.config.value("gpu-threads", k), p.config.value("shader-path", std::string{}));
    gpu.ntt_init(k - rel.sample_size, k, n, field::modulus(), omega_k.data(), omega_2k.data(), omega_n.data());
    std::array<unsigned char, 32> seed;
    if (RAND_bytes(seed.data(), seed.size()) != 1) throw std::runtime_error("Cannot generate encoding mask seed");
    h::proof proof;
    proof.relation_id = rel.id;
    auto transcript = h::statement_transcript(rel);
    json timings;
    std::vector<h::digest> digests;
    const bool use_cache = p.config.value("cache-encoded-rows", true);
    const bool verify_cache = p.config.value("verify-encoded-cache", false);
    const bool direct_stage2 = p.config.value("direct-stage2", true);
    const bool verify_direct = p.config.value("verify-direct-stage2", false);
    const size_t encode_batch_rows = p.config.value("encode-batch-rows", size_t{64});
    const bool fused_tests = use_cache && p.config.value("fused-tests", true);
    if (encode_batch_rows > 512)
        throw std::invalid_argument("encode-batch-rows must be between 0 and 512");
    if (verify_cache && !use_cache)
        throw std::invalid_argument("Cache replay validation requires cache-encoded-rows");
    if (verify_direct && !direct_stage2)
        throw std::invalid_argument("Direct Stage-2 validation requires direct-stage2");
    timings["direct_stage2"] = {{"enabled", direct_stage2}, {"replay_verified", false}};
    timings["optimizations"] = {{"encode_batch_rows", encode_batch_rows},
        {"fused_tests", fused_tests}, {"test_domain_size", fused_tests ? n / 2 : n}};
    std::optional<h::detail::encoded_rows> cache1, cache2;
    std::optional<h::detail::coefficient_matrix<field>> matrix;
    auto phase = clock::now();
    if (use_cache) cache1.emplace(gpu, rel.layout);
    if (direct_stage2) matrix.emplace(rel.columns, rel.relation_rows);
    execute<h::stage::stage1>(p, gpu, seed, digests, rel.layout, cache1 ? &*cache1 : nullptr,
                             matrix ? &*matrix : nullptr, encode_batch_rows);
    auto stage1_leaves = verify_direct ? digests : std::vector<h::digest>{};
    ligero::vm::zkp::merkle_tree<ligero::vm::zkp::sha256> tree1;
    tree1 = std::move(digests);
    proof.stage1_root = tree1.root();
    timings["stage1_seconds"] = seconds(phase);
    if (verify_direct) {
        phase = clock::now();
        std::vector<h::digest> replay;
        execute<h::stage::stage1>(p, gpu, seed, replay, rel.layout, nullptr, nullptr, size_t{0});
        if (stage1_leaves != replay)
            throw std::runtime_error("Stage-1 commitment changed during coefficient capture");
        timings["direct_stage2"]["stage1_replay_validation_seconds"] = seconds(phase);
    }
    const auto r = h::bind_stage1<field>(transcript, proof);

    phase = clock::now();
    digests.clear();
    if (use_cache) cache2.emplace(gpu, rel.layout);
    if (direct_stage2) {
        timings["direct_stage2"]["raw_entries"] = matrix->raw_entry_count();
        timings["direct_stage2"]["stored_entries"] = matrix->stored_entry_count();
        timings["direct_stage2"]["storage_bytes"] = matrix->storage_bytes();
        auto part = clock::now();
        const auto coefficients = matrix->evaluate(r, p.config.value("coefficient-threads", size_t{0}));
        timings["direct_stage2"]["evaluate_seconds"] = seconds(part);
        part = clock::now();
        h::detail::commit_coefficients<field>(gpu, coefficients, rel.layout, digests, proof,
                                             cache2 ? &*cache2 : nullptr, encode_batch_rows);
        timings["direct_stage2"]["encode_commit_seconds"] = seconds(part);
        matrix.reset();
    } else {
        execute<h::stage::stage2>(p, gpu, r, digests, proof, rel.layout, cache2 ? &*cache2 : nullptr);
    }
    auto stage2_leaves = verify_direct ? digests : std::vector<h::digest>{};
    ligero::vm::zkp::merkle_tree<ligero::vm::zkp::sha256> tree2;
    tree2 = std::move(digests);
    proof.stage2_root = tree2.root();
    timings["stage2_seconds"] = seconds(phase);
    if (verify_direct) {
        phase = clock::now();
        std::vector<h::digest> replay_leaves;
        h::proof replay;
        execute<h::stage::stage2>(p, gpu, r, replay_leaves, replay, rel.layout);
        if (stage2_leaves != replay_leaves || proof.instance_sum != replay.instance_sum)
            throw std::runtime_error("Direct Stage-2 commitment or affine term differs from replay");
        timings["direct_stage2"]["replay_verified"] = true;
        timings["direct_stage2"]["stage2_replay_validation_seconds"] = seconds(phase);
    }
    const auto challenges = h::bind_stage2<field>(transcript, proof, r);

    phase = clock::now();
    if (fused_tests) {
        try {
            h::detail::derive_fused_cached_rows<field>(gpu, challenges, rel.layout,
                cache1->rows(), cache2->rows(), proof,
                p.config.value("shader-path", std::string{}));
        } catch (const h::detail::fused_test_limit_error& error) {
            // The bounded reference path remains usable for larger circuits
            // or adapters whose binding limits cannot hold tiled partials.
            timings["optimizations"]["fused_tests"] = false;
            timings["optimizations"]["test_domain_size"] = n;
            timings["optimizations"]["fused_test_fallback"] = error.what();
            h::detail::derive_cached_rows(gpu, challenges, *cache1, *cache2, proof);
        }
    }
    else if (use_cache) h::detail::derive_cached_rows(gpu, challenges, *cache1, *cache2, proof);
    else execute<h::stage::stage5>(p, gpu, seed, challenges, proof, rel.layout);
    const auto v = fingerprint_value(rel, proof);
    proof.v = v.export_limbs();
    timings["derived_rows_seconds"] = seconds(phase);
    const auto indices = h::bind_tests_and_sample(transcript, rel, proof);

    phase = clock::now();
    if (use_cache) {
        gpu.sampling_init(indices);
        cache1->sample(indices.size(), true, proof.sampled_stage1_rows);
        cache2->sample(indices.size(), false, proof.sampled_stage2_rows);
    } else execute<h::stage::stage6>(p, gpu, seed, challenges, indices, proof, rel.layout);
    proof.stage1_decommit = tree1.decommit(indices);
    proof.stage2_decommit = tree2.decommit(indices);
    timings["openings_seconds"] = seconds(phase);
    timings["encoded_cache"] = {{"enabled", use_cache},
        {"bytes", use_cache ? cache1->bytes() + cache2->bytes() : 0},
        {"stage1_rows", use_cache ? cache1->row_count() : 0},
        {"stage2_rows", use_cache ? cache2->row_count() : 0}, {"replay_verified", false}};
    if (verify_cache) {
        phase = clock::now();
        h::proof replay;
        execute<h::stage::stage5>(p, gpu, seed, challenges, replay, rel.layout);
        if (proof.code1 != replay.code1 || proof.code2 != replay.code2 ||
            proof.linear != replay.linear || proof.quadratic != replay.quadratic ||
            proof.fingerprint != replay.fingerprint)
            throw std::runtime_error("Cached test rows differ from VM replay");
        execute<h::stage::stage6>(p, gpu, seed, challenges, indices, replay, rel.layout);
        auto same_rows = [](const auto& a, const auto& b) {
            return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(),
                [](const auto& x, const auto& y) {
                    return x.tag == y.tag && x.flattened_limbs == y.flattened_limbs;
                });
        };
        if (!same_rows(proof.sampled_stage1_rows, replay.sampled_stage1_rows) ||
            !same_rows(proof.sampled_stage2_rows, replay.sampled_stage2_rows))
            throw std::runtime_error("Cached openings differ from VM replay");
        timings["encoded_cache"]["replay_verified"] = true;
        timings["cache_replay_validation_seconds"] = seconds(phase);
    }
    phase = clock::now();
    auto encoder = make_encoder(rel);
    if (!h::verify_rows(encoder, rel, challenges, indices, proof))
        throw std::runtime_error("Generated Ligetron component failed self-verification");
    timings["ligetron_self_verify_seconds"] = seconds(phase);

    temporary_directory temporary;
    phase = clock::now();
    run_helper(helper, {"prove", "--artifacts", directory.string(), "--r", decimal(r),
        "--s", decimal(challenges.s), "--v", decimal(v), "--proof", (temporary.path / "proof.bin").string(),
        "--report", (temporary.path / "report.json").string()});
    timings["groth16_process_seconds"] = seconds(phase);
    timings["groth16"] = read_json(temporary.path / "report.json");
    proof.groth16 = read_bytes(temporary.path / "proof.bin", 1024 * 1024);
    timings["proving_seconds"] = seconds(start);
    phase = clock::now();
    write_proof(output, proof);
    timings["serialization_seconds"] = seconds(phase);
    timings["total_seconds"] = seconds(start);
    timings["proof_bytes"] = fs::file_size(output);
    timings["r"] = decimal(r); timings["s"] = decimal(challenges.s); timings["v"] = decimal(v);
    timings["online_passes"] = {1, 2, 5, 6};
    timings["vm_passes"] = json::array({1});
    if (!direct_stage2) timings["vm_passes"].push_back(2);
    if (!use_cache) { timings["vm_passes"].push_back(5); timings["vm_passes"].push_back(6); }
    timings["relation_id"] = rel.id;
    write_json(output.string() + ".metrics.json", timings);
    std::cout << "Hybrid proof written: " << output << '\n';
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc < 4) throw std::runtime_error("Usage: hybrid_prover setup|columns-setup CONFIG DIR [HELPER] | prove|columns-prove CONFIG DIR PROOF [HELPER] | columns-serve CONFIG SETUP SOCKET | extract CONFIG DIR SAMPLES | columns-bind CONFIG SETUP EXTRACTION");
        const std::string command = argv[1];
        const bool setup_command = command == "setup" || command == "columns-setup";
        const bool prove_command = command == "prove" || command == "columns-prove";
        const bool serve_command = command == "columns-serve";
        if ((!setup_command && !prove_command && !serve_command && command != "extract" && command != "columns-bind") ||
            (serve_command && argc != 5) || (setup_command && argc != 4 && argc != 5) || (prove_command && argc != 5 && argc != 6) ||
            ((command == "extract" || command == "columns-bind") && argc != 5))
            throw std::runtime_error("Invalid hybrid prover arguments");
        program p(argv[2]); const fs::path directory = fs::absolute(argv[3]);
        if (p.arithmetic && (command=="setup" || command=="prove"))
            throw std::runtime_error("Reusable arithmetic circuits require the columns protocol");
        if (command == "extract") {
            size_t consumed = 0; const std::string input = argv[4];
            const auto samples = std::stoull(input,&consumed);
            if (consumed != input.size() || samples > UINT32_MAX) throw std::runtime_error("Invalid sample count");
            extract(p,directory,static_cast<uint32_t>(samples)); return 0;
        }
        if (serve_command) { columns_serve(p,directory,fs::absolute(argv[4])); return 0; }
        if (command == "columns-bind") { columns_bind(p,directory,fs::absolute(argv[4])); return 0; }
        const fs::path helper = argc == (setup_command ? 5 : 6) ? fs::path(argv[argc-1]) :
            fs::absolute(argv[0]).parent_path()/"hybrid_groth16";
        if (command == "setup") setup(p,directory,helper);
        else if (command == "columns-setup") columns_setup(p,directory,helper);
        else if (command == "columns-prove") columns_prove(p,directory,fs::absolute(argv[4]),helper);
        else prove(p,directory,fs::absolute(argv[4]),helper);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Hybrid prover failed: " << e.what() << '\n'; return 1;
    }
}

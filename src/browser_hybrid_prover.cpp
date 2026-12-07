// Browser counterpart of the native resident column prover. All witness work
// executes in Wasm/WebGPU; the browser sends the resulting Ligetron component
// and transcript tuple to the separately preloaded Groth16 backend.
#include "hybrid_app.hpp"
#include <emscripten/emscripten.h>
#include <memory>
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
#include <ligetron/vm/wasm/engine.hpp>
#include <ligetron/vm/wasm/interpreter.hpp>
#include <ligetron/vm/wasm/plugins/env_plugin.hpp>
#include <ligetron/vm/wasm/plugins/wasip1_plugin.hpp>

using namespace hybrid_app;
namespace wasm = ligero::vm::wasm;

namespace {
// Optional UI progress hook; never contains witness values or transcript data.
void browser_progress(const char* phase) {
    EM_ASM({
        if (typeof Module['onProgress'] === 'function') {
            try { Module['onProgress'](UTF8ToString($0)); } catch (_) {}
        }
    }, phase);
}

h::detail::gpu_poseidon::kernel_variant poseidon_kernel(const json& config) {
    const auto kernel=config.value("poseidon-gpu-kernel",std::string{"sparse"});
    if (kernel=="scalar") return h::detail::gpu_poseidon::kernel_variant::scalar;
    if (kernel=="cooperative") return h::detail::gpu_poseidon::kernel_variant::cooperative;
    if (kernel=="sparse") return h::detail::gpu_poseidon::kernel_variant::sparse;
    throw std::invalid_argument("poseidon-gpu-kernel must be scalar, cooperative, or sparse");
}

size_t browser_cpu_threads() {
#if defined(__EMSCRIPTEN_PTHREADS__)
    return std::min<unsigned>(LIGETRON_BROWSER_MAX_WORKERS,
                              std::max(1u,std::thread::hardware_concurrency()));
#else
    return 1;
#endif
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

    void clear_witness() {
        if (!witness.empty()) OPENSSL_cleanse(witness.data(),witness.size());
        std::vector<uint8_t>().swap(witness);
    }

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
        const bool has_circuit_sha=config.contains("circuit-sha256");
        const bool has_circuit_poseidon=config.contains("circuit-poseidon-hash");
        if (has_circuit_sha!=has_circuit_poseidon)
            throw std::runtime_error("Circuit identity requires both circuit-sha256 and circuit-poseidon-hash");
        std::optional<h::digest> circuit_sha,circuit_poseidon;
        if (has_circuit_sha) {
            if (!config.contains("circuit"))
                throw std::runtime_error("Authenticated circuit identity requires an arithmetic circuit");
            circuit_sha=h::json_detail::parse_digest(config.at("circuit-sha256"));
            circuit_poseidon=h::json_detail::parse_digest(config.at("circuit-poseidon-hash"));
            (void)h::poseidon_digest_field(*circuit_poseidon);
        }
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
            browser_progress("Loading payment circuit");
            if (config.value("hash",std::string{"poseidon1"})!="poseidon1")
                throw std::runtime_error("Reusable arithmetic public inputs require Poseidon1 columns protocol");
            config["hash"]="poseidon1";
            arithmetic=std::make_unique<h::arithmetic_circuit>(path);
            description.public_input_count=arithmetic->public_count();
            description.statement=json{{"arithmetic_format","LCIR0002"},
                {"field","bn254fr"},{"public_input_count",arithmetic->public_count()}}.dump();
            browser_progress("Checking circuit identity");
            if (circuit_sha) {
                // This pair must be pinned together by the trusted asset
                // manifest, produced from a previously validated native setup.
                // SHA256 authenticates these exact LCIR bytes; the paired
                // Poseidon identity is still checked against the trusted
                // relation below. An unauthenticated caller-supplied pair is
                // not a substitute for computing the program's Poseidon hash.
                const auto actual=ligero::vm::zkp::hash<ligero::vm::zkp::sha256>(
                    ligero::vm::zkp::byte_view(arithmetic->encoded));
                if (actual!=*circuit_sha)
                    throw std::runtime_error("Arithmetic circuit SHA256 differs from authenticated identity");
                description.program_hash=*circuit_poseidon;
            } else {
                description.program_hash=h::poseidon_digest(h::poseidon1<field>::hash_bytes(
                    h::poseidon1_domain::program,arithmetic->encoded));
            }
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

struct columns_resident {
    program& p;
    h::relation rel;
    fs::path matrix_path;
    ligero::webgpu_context gpu;
    std::optional<h::detail::coefficient_matrix<field>> matrix;
    std::optional<h::detail::encoded_rows> cache1, cache2;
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
        browser_progress("Preparing fixed matrix");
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
        browser_progress("Preparing GPU pipelines");
        gpu.webgpu_init(p.config.value("gpu-threads",k),p.config.value("shader-path",std::string{}));
        gpu.ntt_init(k-rel.sample_size,k,n,field::modulus(),omega_k.data(),omega_2k.data(),omega_n.data());
        if(rel.masked_columns) gpu.ntt_set_coset(mpz_class{5},field::modulus());
        cache1.emplace(gpu,rel.layout); cache2.emplace(gpu,rel.layout);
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
        struct witness_cleanup {
            program& p;
            ~witness_cleanup() { p.clear_witness(); }
        } cleanup{p};
        const auto online_start = clock::now();
        cache1->reset(); cache2->reset();
        json timings;
        browser_progress("Loading payment witness");
        timings["witness_load_validate_seconds"]=p.prepare_witness(request);
        std::array<unsigned char,32> seed;
        if (RAND_bytes(seed.data(),seed.size()) != 1) throw std::runtime_error("Cannot generate masking seed");
        h::proof proof; proof.columns_protocol = true; proof.masked_columns=rel.masked_columns; proof.relation_id = rel.id;
        proof.public_inputs=p.public_inputs;
        auto transcript = initial_transcript;
        h::columns_bind_public_inputs(transcript,rel,proof);
        auto phase = clock::now();
        std::vector<h::digest> leaves;
        const auto batch = p.config.value("encode-batch-rows",size_t{64});
        if (!batch || batch > 512) throw std::runtime_error("Column protocol needs encode-batch-rows 1..512");
        browser_progress("Encoding witness");
        execute<h::stage::stage1>(p,gpu,seed,leaves,rel.layout,&*cache1,nullptr,batch,rel.hash=="poseidon1",rel.masked_columns);
        p.clear_witness(); // Later stages consume the resident encoded caches.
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
        browser_progress("Committing witness");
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
        browser_progress("Evaluating fixed matrix");
        auto coefficients = matrix->evaluate(challenges.r,browser_cpu_threads());
        proof.instance_sum = (coefficients[0]-h::columns_public_correction<field>(rel,proof,challenges.r)).export_limbs();
        timings["coefficient_evaluate_seconds"] = seconds(phase);
        phase = clock::now();
        browser_progress("Encoding coefficients");
        h::detail::encode_coefficients<field>(gpu,coefficients,rel.layout,*cache2,batch);
        coefficients.clear(); coefficients.shrink_to_fit();
        timings["coefficient_encode_seconds"] = seconds(phase);
        phase = clock::now();
        browser_progress("Running proof tests");
        h::detail::derive_fused_cached_rows<field>(gpu,challenges,rel.layout,cache1->rows(),cache2->rows(),proof,
            p.config.value("shader-path",std::string{}),32,true,&*fused_program);
        if(masks) masks->add_responses(proof);
        timings["derived_rows_seconds"] = seconds(phase);
        const auto indices = h::columns_bind_tests(transcript,rel,proof); proof.indices = indices;
        phase = clock::now();
        browser_progress("Opening proof columns");
        h::detail::sample_columns(gpu,*cache1,indices,true,proof.sampled_stage1_rows);
        h::detail::sample_columns(gpu,*cache2,indices,false,proof.sampled_stage2_rows);
        if(masks) masks->open(indices,proof);
        proof.stage1_decommit = gpu_tree ? gpu_tree->decommit(indices) :
            (rel.hash=="poseidon1" ? poseidon_tree.decommit(indices) : tree.decommit(indices));
        challenges.s = h::columns_bind_openings<field>(transcript,proof);
        const auto fingerprint = h::columns_fingerprint(rel,proof,challenges.s,challenges.r); proof.v = fingerprint.export_limbs();
        timings["openings_and_fingerprint_seconds"] = seconds(phase);
        // The independent native verifier audits the submitted component.
        // Browser proving stops after construction rather than repeating that work.
        timings["ligetron_self_verify_seconds"] = 0.0;
        timings["self_verification"] = false;
        timings["witness_dependent_seconds_excluding_serialization"] = seconds(online_start);
        timings["witness_dependent_wall_seconds"] = timings["witness_dependent_seconds_excluding_serialization"];
        timings["encoded_cache_bytes"] = cache1->bytes()+cache2->bytes();
        timings["vm_passes"] = p.arithmetic ? json::array() : json::array({1});
        timings["arithmetic_replays"] = p.arithmetic ? 1 : 0;
        timings["arithmetic_replay_mode"] = p.arithmetic ? "witness-only" : "vm";
        timings["encoding_cache_mode"] = "batch-command";
        timings["committed_stages"] = {1};
        timings["r"] = decimal(challenges.r); timings["s"] = decimal(challenges.s); timings["f"] = decimal(fingerprint);
        timings["relation_id"] = rel.id;
        timings["preloaded"] = true;
        timings["native_verified"] = false;
        if (p.arithmetic) timings["public_inputs"]=p.public_json();
        return {std::move(proof),std::move(timings)};
    }
};

std::unique_ptr<program> resident_program;
std::unique_ptr<columns_resident> resident_prover;
std::string response;
bool request_active=false;
struct request_guard {
    request_guard() {
        if (request_active) throw std::runtime_error("Browser prover already has an active request");
        request_active=true;
    }
    ~request_guard() { request_active=false; }
};

const char* failed(const std::exception& error) {
    response=json{{"ok",false},{"error",error.what()}}.dump();
    return response.c_str();
}
} // namespace

extern "C" EMSCRIPTEN_KEEPALIVE const char* browser_hybrid_preload(
    const char* config_json, const char* directory) {
    try {
        request_guard guard;
        if (resident_prover) throw std::runtime_error("Browser prover is already initialized");
        auto input=std::make_unique<program>(config_json);
        auto prover=std::make_unique<columns_resident>(*input,directory);
        prover->readiness["execution_environment"]="browser-wasm-webgpu";
        prover->readiness["cpu_threads"]=browser_cpu_threads();
        prover->readiness["allocator"]="mimalloc";
        prover->readiness["self_verification"]=false;
        response=json{{"ok",true},{"ready",prover->readiness}}.dump();
        resident_program=std::move(input);
        resident_prover=std::move(prover);
        return response.c_str();
    } catch (const std::exception& error) { return failed(error); }
}

extern "C" EMSCRIPTEN_KEEPALIVE const char* browser_hybrid_prove(const char* output_path) {
    try {
        request_guard guard;
        if (!resident_prover) throw std::runtime_error("Browser prover must be preloaded first");
        const fs::path output(output_path);
        if (!output.is_absolute() || !fs::is_directory(output.parent_path()) ||
            fs::exists(output) || fs::exists(output.string()+".partial"))
            throw std::runtime_error("Output must be a new absolute path in an existing directory");
        const auto request_start=clock::now();
        auto [proof,metrics]=resident_prover->prove_native();
        const auto serialize_start=clock::now();
        browser_progress("Preparing proof for upload");
        write_proof_streaming(output,proof);
        metrics["serialization_seconds"]=seconds(serialize_start);
        metrics["serialization_mode"]="streaming-json-gzip";
        metrics["serialization_gzip_level"]=4;
        metrics["proof_bytes"]=fs::file_size(output);
        metrics["browser_request_seconds"]=seconds(request_start);
        metrics["execution_environment"]="browser-wasm-webgpu";
        metrics["cpu_threads"]=browser_cpu_threads();
        metrics["allocator"]="mimalloc";
        write_json(output.string()+".metrics.json",metrics);
        json result={{"ok",true},{"proof_path",output.string()},{"native_verified",false},
            {"tuple",{{"r",metrics.at("r")},{"s",metrics.at("s")},{"f",metrics.at("f")},
                      {"indices",proof.indices}}},{"metrics",std::move(metrics)}};
        if (resident_program->arithmetic) result["tuple"]["public_inputs"]=resident_program->public_json();
        response=result.dump();
        return response.c_str();
    } catch (const std::exception& error) { return failed(error); }
}

extern "C" EMSCRIPTEN_KEEPALIVE const char* browser_hybrid_set_inputs(const char* input_json) {
    try {
        request_guard guard;
        if (!resident_prover || !resident_program->arithmetic)
            throw std::runtime_error("Reusable arithmetic prover must be preloaded first");
        const auto input=json::parse(input_json);
        if (!input.is_object() || input.size()!=2 || !input.contains("witness") || !input.contains("public-inputs"))
            throw std::runtime_error("Expected witness and public-inputs");
        const fs::path path=input.at("witness").get<std::string>();
        auto values=program::parse_public(input.at("public-inputs"));
        if (values.size()!=resident_program->arithmetic->public_count())
            throw std::runtime_error("Wrong public input count");
        resident_program->witness_path=path;
        resident_program->public_inputs=std::move(values);
        response=json{{"ok",true},{"public_inputs",resident_program->public_json()}}.dump();
        return response.c_str();
    } catch (const std::exception& error) { return failed(error); }
}

extern "C" EMSCRIPTEN_KEEPALIVE const char* browser_hybrid_clear_inputs() {
    try {
        request_guard guard;
        if (resident_program) {
            resident_program->clear_witness();
            resident_program->witness_path.clear();
            resident_program->public_inputs.clear();
        }
        response=json{{"ok",true}}.dump();
        return response.c_str();
    } catch (const std::exception& error) { return failed(error); }
}

int main() { return 0; }

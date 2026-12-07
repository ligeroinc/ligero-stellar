#include "hybrid_app.hpp"
#include <ligetron/core/hybrid/verifier.hpp>
#include <ligetron/core/hybrid/columns.hpp>

using namespace hybrid_app;

int main(int argc, char** argv) {
    try {
        if (argc < 3 || argc > 5)
            throw std::runtime_error("Usage: hybrid_verifier TRUSTED_SETUP_DIR PROOF [COMPANION [EXPECTED_PUBLIC_INPUTS.json]]");
        const auto start = clock::now();
        const fs::path directory = fs::absolute(argv[1]);
        const fs::path helper = argc >= 4 ? fs::path(argv[3]) :
            fs::absolute(argv[0]).parent_path() / "hybrid_groth16";
        const auto rel = load_relation(directory);
        const auto proof = read_proof(argv[2], rel);
        if (rel.public_input_count) {
            if (argc != 5) throw std::runtime_error("Dynamic proof verification requires expected public inputs");
            const auto expected = read_json(argv[4]);
            const auto& inputs = expected.is_object() ? expected.at("public_inputs") : expected;
            if (proof.public_inputs != parse_public_inputs(inputs,rel.public_input_count))
                throw std::runtime_error("Proof public inputs differ from expected statement");
        } else if (argc == 5) throw std::runtime_error("Fixed relation does not accept dynamic public inputs");
        if (rel.columns_protocol) {
            auto transcript = h::columns_statement_transcript(rel);
            h::columns_bind_public_inputs(transcript,rel,proof);
            auto challenges = h::columns_bind_stage1<field>(transcript,proof);
            const auto indices = h::columns_bind_tests(transcript,rel,proof);
            challenges.s = h::columns_bind_openings<field>(transcript,proof);
            auto encoder = make_encoder(rel);
            const auto row_start = clock::now();
            if (!h::verify_column_rows(encoder,rel,challenges,indices,proof))
                throw std::runtime_error("Column Ligetron component rejected");
            const auto row_seconds = seconds(row_start);
            const auto fingerprint = h::columns_fingerprint(rel,proof,challenges.s,challenges.r);
            temporary_directory temporary;
            write_bytes(temporary.path/"proof.bin",proof.groth16);
            write_json(temporary.path/"indices.json",indices);
            const auto companion_start = clock::now();
            run_helper(helper,{"columns-verify","--metadata",(directory/"metadata.json").string(),
                "--vk",(directory/"verifying.key").string(),"--r",decimal(challenges.r),
                "--s",decimal(challenges.s),"--f",decimal(fingerprint),
                "--indices",(temporary.path/"indices.json").string(),"--proof",(temporary.path/"proof.bin").string()});
            std::cout << json{{"verified",true},{"total_seconds",seconds(start)},
                {"ligetron_rows_seconds",row_seconds},{"companion_process_seconds",seconds(companion_start)},
                {"r",decimal(challenges.r)},{"s",decimal(challenges.s)},{"f",decimal(fingerprint)},
                {"relation_id",rel.id}}.dump() << '\n';
            std::cout << "Column hybrid verify result: true\n"; return 0;
        }
        auto transcript = h::statement_transcript(rel);
        const auto r = h::bind_stage1<field>(transcript, proof);
        const auto challenges = h::bind_stage2<field>(transcript, proof, r);
        const auto indices = h::bind_tests_and_sample(transcript, rel, proof);
        auto encoder = make_encoder(rel);
        const auto row_start = clock::now();
        if (!h::verify_rows(encoder, rel, challenges, indices, proof))
            throw std::runtime_error("Ligetron component rejected");
        const double row_seconds = seconds(row_start);
        const auto v = fingerprint_value(rel, proof);
        if (v != from_limbs(proof.v)) throw std::runtime_error("Shared matrix value mismatch");
        temporary_directory temporary;
        write_bytes(temporary.path / "proof.bin", proof.groth16);
        run_helper(helper, {"verify", "--vk", (directory / "verifying.key").string(),
            "--r", decimal(r), "--s", decimal(challenges.s), "--v", decimal(v),
            "--proof", (temporary.path / "proof.bin").string()});
        std::cout << json{{"verified", true}, {"total_seconds", seconds(start)},
            {"ligetron_rows_seconds", row_seconds}, {"r", decimal(r)}, {"s", decimal(challenges.s)},
            {"v", decimal(v)}, {"relation_id", rel.id}}.dump() << '\n';
        std::cout << "Hybrid verify result: true\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Hybrid verification failed: " << e.what() << '\n';
        return 1;
    }
}

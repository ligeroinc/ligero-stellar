// Standalone public-proof roundtrip and serialization benchmark. No GPU needed.
#include "hybrid_app.hpp"
#include <numeric>

using namespace hybrid_app;

namespace {
void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

std::string decompress(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    boost::iostreams::filtering_istream stream;
    stream.push(boost::iostreams::gzip_decompressor());
    stream.push(file);
    return {std::istreambuf_iterator<char>(stream), {}};
}

struct discard_buffer : std::streambuf {
    std::streamsize xsputn(const char*, std::streamsize count) override { return count; }
    int_type overflow(int_type value) override { return value; }
};

struct failed_buffer : std::streambuf {
    std::streamsize xsputn(const char*, std::streamsize) override { return 0; }
    int_type overflow(int_type) override { return traits_type::eof(); }
};

void equivalent(const h::proof& proof) {
    std::ostringstream encoded;
    h::write_proof_json_streaming(encoded, proof);
    check(encoded.str() == h::proof_to_json(proof).dump(), "Streaming JSON differs from original writer");
}
} // namespace

int main(int argc, char** argv) {
    try {
        check(argc == 4, "Usage: hybrid_streaming_serialization_test SETUP LEAF.gz OUTPUT_DIR");
        const auto relation = load_relation(argv[1]);
        const auto original = decompress(argv[2]);
        auto encoded = json::parse(original);
        const bool native_leaf = encoded.at("groth16") == "";
        if (native_leaf) encoded["groth16"] = "00";
        auto proof = h::proof_from_json(encoded, relation);
        if (native_leaf) proof.groth16.clear();
        check(h::proof_to_json(proof).dump() == original, "Input is not canonical compact JSON");
        equivalent(proof);
        auto variant = proof;
        variant.public_inputs.clear(); equivalent(variant); // Static column v2.
        variant.relation_id = "quote\" slash\\ newline\n \xCE\xBB";
        variant.code1[0] = 0; variant.code1[1] = UINT32_MAX;
        variant.groth16 = {0, 1, 127, 255}; equivalent(variant);
        variant.columns_protocol = false;
        variant.stage2_decommit = proof.stage1_decommit;
        equivalent(variant); // Existing v1 fallback.
        failed_buffer failing;
        std::ostream failed(&failing);
        bool rejected = false;
        try { h::write_proof_json_streaming(failed, proof); }
        catch (const std::exception&) { rejected = true; }
        check(rejected, "Failed stream was not rejected");

        fs::create_directories(argv[3]);
        const fs::path out(argv[3]);
        const auto sentinel = out / "atomic-sentinel.gz";
        { std::ofstream file(sentinel); file << "unchanged"; }
        variant = proof; variant.relation_id = std::string(1, char(0xff));
        rejected = false;
        try { write_proof_streaming(sentinel, variant); }
        catch (const std::exception&) { rejected = true; }
        check(rejected, "Invalid UTF-8 metadata was not rejected");
        { std::ifstream file(sentinel); std::string value; file >> value;
          check(value == "unchanged", "Failed write replaced the destination"); }
        fs::remove(sentinel); fs::remove(sentinel.string() + ".partial");
        rejected = false;
        try { write_proof_streaming(out / "invalid-level.gz", proof, 0); }
        catch (const std::exception&) { rejected = true; }
        check(rejected && !fs::exists(out / "invalid-level.gz.partial"),
              "Invalid compression level created output");

        json result{{"equivalent", true}, {"failureTestsPassed", true},
                    {"jsonBytes", original.size()}, {"measurements", json::array()}};
        for (const auto& method : {"dom-gzip6", "stream-gzip6", "stream-gzip4", "stream-gzip1"}) {
            std::vector<double> durations;
            const auto output = out / (std::string(method) + ".gz");
            for (size_t repeat = 0; repeat < 3; ++repeat) {
                const auto begin = clock::now();
                if (std::string_view(method) == "dom-gzip6") write_proof(output, proof);
                else write_proof_streaming(output, proof, method[11] - '0');
                durations.push_back(seconds(begin));
                check(!fs::exists(output.string() + ".partial"), "Successful write left partial output");
                check(decompress(output) == original, "Decompressed wire bytes changed");
            }
            result["measurements"].push_back({{"method", method}, {"seconds", durations},
                {"meanSeconds", std::accumulate(durations.begin(), durations.end(), 0.0) / durations.size()},
                {"gzipBytes", fs::file_size(output)}, {"path", output.string()}});
        }
        discard_buffer discarded;
        std::ostream sink(&discarded);
        auto begin = clock::now();
        auto dom = h::proof_to_json(proof).dump();
        result["domJsonSeconds"] = seconds(begin);
        begin = clock::now(); h::write_proof_json_streaming(sink, proof);
        result["streamJsonSeconds"] = seconds(begin);
        write_json(out / "report.json", result);
        std::cout << result.dump() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

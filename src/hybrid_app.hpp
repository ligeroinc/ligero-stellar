#pragma once

#include <array>
#include <bit>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <boost/iostreams/filter/gzip.hpp>
#include <boost/iostreams/filtering_stream.hpp>
#include <nlohmann/json.hpp>
#include <ligetron/core/hybrid/serialization.hpp>
#include <ligetron/core/hybrid/streaming_serialization.hpp>
#include <ligetron/core/hybrid/transcript.hpp>
#include <ligetron/core/hybrid/poseidon_protocol.hpp>
#include <ligetron/ff/bn254fr.hpp>
#include <ligetron/ntt/reed_solomon.hpp>
#include <ligetron/ntt/root_of_unity.hpp>
#include <params.hpp>

extern char** environ;

namespace hybrid_app {
namespace fs = std::filesystem;
namespace h = ligero::core::hybrid;
using json = nlohmann::json;
using field = ligero::ff::bn254fr;
using clock = std::chrono::steady_clock;

// v4 is explicitly selected and cannot silently fall back to legacy masking.
inline void configure_column_masking(const json& config,h::relation& rel) {
    if (!config.contains("masking") && !config.contains("coset-shift")) return;
    if (!config.contains("circuit") || config.value("masking",std::string{})!="coset3-v1" ||
        config.value("coset-shift",std::string{})!="5" ||
        config.value("hash",std::string{"poseidon1"})!="poseidon1")
        throw std::invalid_argument("Masked columns require an arithmetic circuit, Poseidon1, masking coset3-v1 and coset-shift 5");
    rel.masked_columns=true;
    rel.coset_shift="5";
}

inline double seconds(clock::time_point begin) {
    return std::chrono::duration<double>(clock::now() - begin).count();
}

inline std::string hex(const h::digest& d) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (auto b : d.data) { out += digits[b >> 4]; out += digits[b & 15]; }
    return out;
}

inline std::string hash_string(const std::string& value) {
    return hex(ligero::vm::zkp::hash<ligero::vm::zkp::sha256>(value));
}

inline h::digest hash_file(const fs::path& path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) throw std::runtime_error("Cannot read " + path.string());
    ligero::vm::zkp::sha256 hash;
    std::array<uint8_t, 65536> bytes;
    while (stream) {
        stream.read(reinterpret_cast<char*>(bytes.data()), bytes.size());
        hash << ligero::vm::zkp::byte_view(bytes.data(), stream.gcount());
    }
    if (!stream.eof()) throw std::runtime_error("Read failed: " + path.string());
    return hash.flush_digest();
}

inline json read_json(const fs::path& path) {
    std::ifstream stream(path);
    if (!stream) throw std::runtime_error("Cannot read " + path.string());
    return json::parse(stream);
}

inline void write_json(const fs::path& path, const json& value) {
    const auto partial = path.string() + ".partial";
    { std::ofstream stream(partial);
      stream << value.dump(2) << '\n';
      stream.close();
      if (!stream) throw std::runtime_error("Cannot write " + path.string()); }
    fs::rename(partial, path);
}

inline std::string relation_id(const h::relation& rel) {
    auto data = h::relation_to_json(rel);
    data.erase("id");
    const auto text=data.dump();
    if (rel.columns_protocol && rel.hash=="poseidon1") return hex(h::poseidon_digest(
        h::poseidon1<field>::hash_bytes(h::poseidon1_domain::relation,std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()),text.size()))));
    return hash_string(text);
}

inline h::relation load_relation(const fs::path& directory) {
    auto rel = h::relation_from_json(read_json(directory / "relation.json"));
    if (relation_id(rel) != rel.id)
        throw std::runtime_error("Trusted relation manifest digest mismatch");
    if (hex(hash_file(directory / "verifying.key")) != rel.vk_digest)
        throw std::runtime_error("Verification key digest mismatch");
    if ((!rel.columns_protocol && rel.sample_size != ligero::vm::params::sample_size) ||
        rel.security_level != ligero::vm::params::security_level)
        throw std::runtime_error("Unsupported hybrid security parameters");
    return rel;
}

inline void run_helper(const fs::path& executable, std::vector<std::string> args) {
    args.insert(args.begin(), fs::absolute(executable).string());
    std::vector<char*> argv;
    for (auto& arg : args) argv.push_back(arg.data());
    argv.push_back(nullptr);
    pid_t pid;
    const int error = posix_spawn(&pid, argv[0], nullptr, nullptr, argv.data(), environ);
    if (error != 0) throw std::runtime_error("Cannot start Groth16 companion: " + std::to_string(error));
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) throw std::runtime_error("Cannot wait for Groth16 companion");
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        throw std::runtime_error("Groth16 companion rejected or failed");
}

struct temporary_directory {
    fs::path path;
    temporary_directory() {
        auto pattern = (fs::temp_directory_path() / "ligetron-hybrid-XXXXXX").string();
        if (!mkdtemp(pattern.data())) throw std::runtime_error("Cannot create temporary directory");
        path = pattern;
    }
    ~temporary_directory() { std::error_code ec; fs::remove_all(path, ec); }
};

inline std::vector<uint8_t> read_bytes(const fs::path& path, size_t limit) {
    const auto size = fs::file_size(path);
    if (size > limit) throw std::runtime_error("File exceeds expected size: " + path.string());
    std::ifstream stream(path, std::ios::binary);
    std::vector<uint8_t> out(size);
    stream.read(reinterpret_cast<char*>(out.data()), out.size());
    if (!stream) throw std::runtime_error("Cannot read " + path.string());
    return out;
}

inline void write_bytes(const fs::path& path, const std::vector<uint8_t>& bytes) {
    std::ofstream stream(path, std::ios::binary);
    stream.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    stream.close();
    if (!stream) throw std::runtime_error("Cannot write " + path.string());
}

inline field from_limbs(const h::field_limbs& limbs) {
    field value;
    value.import_limbs(limbs);
    if (value.export_limbs() != limbs) throw std::runtime_error("Noncanonical scalar");
    return value;
}

inline std::string decimal(const field& value) {
    std::ostringstream stream;
    stream << value;
    return stream.str();
}

inline std::vector<h::field_limbs> parse_public_inputs(const json& values, size_t expected) {
    if (!values.is_array() || values.size() != expected)
        throw std::runtime_error("Expected exact public input array");
    std::vector<h::field_limbs> result;
    for (const auto& value : values) {
        if (!value.is_string()) throw std::runtime_error("Public input must be a canonical decimal string");
        const auto text = value.get<std::string>();
        if (text.empty() || (text.size() > 1 && text[0] == '0') || text.size() > 78 ||
            !std::ranges::all_of(text, [](char c) { return c >= '0' && c <= '9'; }))
            throw std::runtime_error("Noncanonical public input");
        mpz_class integer;
        if (integer.set_str(text,10) != 0 || integer >= field::modulus())
            throw std::runtime_error("Public input outside native field");
        field element; element.data() = integer;
        result.push_back(element.export_limbs());
    }
    return result;
}

inline ligero::ntt::reed_solomon<field> make_encoder(const h::relation& rel) {
    namespace bn = ligero::ff::bn254;
    const auto klog = std::countr_zero(rel.packing_size);
    const auto nlog = std::countr_zero(rel.codeword_size);
    if (!std::has_single_bit(rel.packing_size) || !std::has_single_bit(rel.codeword_size) ||
        rel.codeword_size != 4ull * rel.packing_size || rel.packing_size <= rel.sample_size ||
        klog > bn::message_root.order_log2() || nlog > bn::codeword_root.order_log2())
        throw std::runtime_error("Unsupported hybrid encoding parameters");
    ligero::ntt::reed_solomon<field> encoder{bn::message_root, static_cast<uint32_t>(klog), bn::codeword_root,
            static_cast<uint32_t>(nlog)};
    if (rel.masked_columns) {
        if (rel.coset_shift!="5") throw std::runtime_error("Unsupported masked encoding coset");
        field power; field::powm_ui(power,field{5u},rel.codeword_size);
        if (power==field{1u}) throw std::runtime_error("Encoding coset intersects message domain");
        encoder.set_coset(field{5u});
    }
    return encoder;
}

inline field fingerprint_value(const h::relation& rel, const h::proof& p) {
    auto encoder = make_encoder(rel);
    if (p.fingerprint.size() != size_t(rel.codeword_size) * 8)
        throw std::runtime_error("Invalid fingerprint width");
    std::vector<field> row(rel.codeword_size);
    for (size_t i = 0; i < row.size(); ++i) {
        h::field_limbs limbs;
        std::copy_n(p.fingerprint.begin() + i * 8, 8, limbs.begin());
        row[i] = from_limbs(limbs);
    }
    if (!encoder.is_codeword(row, 2 * rel.packing_size - 1))
        throw std::runtime_error("Invalid fingerprint degree");
    encoder.inplace_decode(row);
    auto v = from_limbs(p.instance_sum);
    for (size_t i = 0; i < rel.packing_size - rel.sample_size; ++i) v += row[i];
    return v;
}

inline void write_proof(const fs::path& path, const h::proof& p) {
    const auto data = h::proof_to_json(p).dump();
    const auto partial = path.string() + ".partial";
    std::ofstream file(partial, std::ios::binary);
    if (!file) throw std::runtime_error("Cannot write hybrid proof");
    {
        boost::iostreams::filtering_ostream stream;
        stream.push(boost::iostreams::gzip_compressor(boost::iostreams::gzip_params(6)));
        stream.push(file);
        stream.write(data.data(), data.size());
    }
    file.close();
    if (!file) throw std::runtime_error("Hybrid proof write failed");
    fs::rename(partial, path);
}

// Opt-in writer for browser proofs. Level 4 keeps the existing gzip JSON wire
// format while avoiding the expensive level-6 compression search. Native callers
// retain write_proof() and its original compression policy unless opted in.
inline void write_proof_streaming(const fs::path& path, const h::proof& p,
                                  int compression_level = 4) {
    if (compression_level < 1 || compression_level > 9)
        throw std::invalid_argument("Expected gzip compression level 1..9");
    const auto partial = path.string() + ".partial";
    std::ofstream file(partial, std::ios::binary);
    if (!file) throw std::runtime_error("Cannot write hybrid proof");
    boost::iostreams::filtering_ostream stream;
    stream.push(boost::iostreams::gzip_compressor(
        boost::iostreams::gzip_params(compression_level)));
    stream.push(file);
    stream.exceptions(std::ios::badbit | std::ios::failbit);
    h::write_proof_json_streaming(stream, p);
    stream.flush();
    // Detaching the final device sets the filtering stream's empty state.
    // Finish errors still propagate from reset(), and file errors are checked.
    stream.exceptions(std::ios::goodbit);
    stream.reset(); // Finish the gzip trailer before committing the output.
    file.close();
    if (!file) throw std::runtime_error("Hybrid proof write failed");
    fs::rename(partial, path);
}

inline h::proof read_proof(const fs::path& path, const h::relation& rel) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Cannot read hybrid proof");
    boost::iostreams::filtering_istream stream;
    stream.push(boost::iostreams::gzip_decompressor());
    stream.push(file);
    uint64_t rows = 0;
    for (auto width : rel.layout) rows += width;
    const uint64_t limit = 16 * 1024 * 1024ull + 12 * 8 *
        (2 * rows * rel.sample_size + 5ull * rel.codeword_size);
    std::string data;
    std::array<char, 65536> block;
    while (stream) {
        stream.read(block.data(), block.size());
        if (data.size() + stream.gcount() > limit)
            throw std::runtime_error("Hybrid proof exceeds relation size limit");
        data.append(block.data(), stream.gcount());
    }
    if (!stream.eof()) throw std::runtime_error("Hybrid proof decompression failed");
    return h::proof_from_json(json::parse(data), rel);
}

} // namespace hybrid_app

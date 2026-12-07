#pragma once

#include <charconv>
#include <concepts>
#include <cstring>
#include <ostream>
#include <string_view>
#include <vector>

#include <ligetron/core/hybrid/serialization.hpp>

namespace ligero::core::hybrid {
namespace streaming_json_detail {

// Large numeric rows bypass nlohmann::json's per-number DOM allocation. Keep
// writes buffered so decimal formatting does not make an ostream call per limb.
class writer {
public:
    explicit writer(std::ostream& stream) : stream_(stream), buffer_(65536) {}

    void append(std::string_view text) {
        while (!text.empty()) {
            if (used_ == buffer_.size()) flush();
            const auto count = std::min(text.size(), buffer_.size() - used_);
            std::memcpy(buffer_.data() + used_, text.data(), count);
            used_ += count;
            text.remove_prefix(count);
        }
    }

    void character(char value) {
        if (used_ == buffer_.size()) flush();
        buffer_[used_++] = value;
    }

    template <std::unsigned_integral Integer> void number(Integer value) {
        if (buffer_.size() - used_ < 20) flush();
        const auto result = std::to_chars(buffer_.data() + used_,
                                          buffer_.data() + buffer_.size(), value);
        if (result.ec != std::errc{}) throw std::runtime_error("Cannot format proof integer");
        used_ = static_cast<size_t>(result.ptr - buffer_.data());
    }

    template <typename Words> void words(const Words& values) {
        character('[');
        bool first = true;
        for (auto value : values) {
            if (!first) character(',');
            number(value);
            first = false;
        }
        character(']');
    }

    void rows(const std::vector<preprocessing::sampled_row>& values) {
        character('[');
        bool first = true;
        for (const auto& value : values) {
            if (!first) character(',');
            append("{\"limbs\":"); words(value.flattened_limbs);
            append(",\"tag\":"); number(static_cast<uint8_t>(value.tag));
            character('}');
            first = false;
        }
        character(']');
    }

    void quoted(std::string_view text) {
        // Metadata is small; retain the existing JSON escaping/UTF-8 behavior.
        append(nlohmann::json(text).dump());
    }

    void flush() {
        if (used_) stream_.write(buffer_.data(), static_cast<std::streamsize>(used_));
        used_ = 0;
        if (!stream_) throw std::runtime_error("Hybrid proof JSON write failed");
    }

private:
    std::ostream& stream_;
    std::vector<char> buffer_;
    size_t used_ = 0;
};
} // namespace streaming_json_detail

// Emit the same compact, sorted-key JSON as proof_to_json(value).dump(). This
// changes neither the protocol schema nor any field validation in the reader.
inline void write_proof_json_streaming(std::ostream& stream, const proof& value) {
    if (!value.columns_protocol) {
        const auto data = proof_to_json(value).dump();
        stream.write(data.data(), static_cast<std::streamsize>(data.size()));
        if (!stream) throw std::runtime_error("Hybrid proof JSON write failed");
        return;
    }
    streaming_json_detail::writer out(stream);
    out.append("{\"code1\":"); out.words(value.code1);
    out.append(",\"coefficient_rows\":"); out.rows(value.sampled_stage2_rows);
    out.append(",\"groth16\":"); out.quoted(json_detail::hex(value.groth16));
    out.append(",\"indices\":"); out.words(value.indices);
    out.append(",\"instance_sum\":"); out.words(value.instance_sum);
    out.append(",\"linear\":"); out.words(value.linear);
    if (!value.public_inputs.empty()) {
        out.append(",\"public_inputs\":[");
        bool first = true;
        for (const auto& input : value.public_inputs) {
            if (!first) out.character(',');
            out.words(input);
            first = false;
        }
        out.character(']');
    }
    out.append(",\"quadratic\":"); out.words(value.quadratic);
    out.append(",\"relation_id\":"); out.quoted(value.relation_id);
    out.append(",\"schema\":");
    out.quoted(value.masked_columns ? "ligetron.hybrid.columns.proof.v4" : value.public_inputs.empty() ? "ligetron.hybrid.columns.proof.v2"
                                         : "ligetron.hybrid.columns.proof.v3");
    out.append(",\"stage1\":{");
    if (value.masked_columns) {
        out.append("\"mask_rows\":[");
        for(size_t i=0;i<3;++i) { if(i) out.character(','); out.words(value.mask_rows[i]); }
        out.append("],");
    }
    out.append("\"opening\":");
    out.append(json_detail::opening_json(value.stage1_decommit).dump());
    out.append(",\"root\":"); out.quoted(json_detail::digest_hex(value.stage1_root));
    out.append(",\"rows\":"); out.rows(value.sampled_stage1_rows);
    out.append("},\"v\":"); out.words(value.v);
    out.character('}');
    out.flush();
}
} // namespace ligero::core::hybrid

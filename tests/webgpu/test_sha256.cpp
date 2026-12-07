#include <array>
#include <cstdint>
#include <filesystem>
#include <vector>

#include <wgpu.hpp>
#include <zkp/hash.hpp>

#define BOOST_TEST_MODULE "WebGPU.sha256"
#include <boost/test/included/unit_test.hpp>

using namespace ligero;
namespace fs = std::filesystem;

namespace {

using digest_type = std::array<uint8_t, 32>;

constexpr size_t num_instances = 1;
const fs::path root_path = fs::path(PROJECT_ROOT_DIR);

struct sha256_fixture {
    sha256_fixture() {
        context.webgpu_init(webgpu::workgroup_size, root_path / "shader");
        context.sha256_init(num_instances);

        state_buffer = context.make_device_buffer(
            num_instances * sizeof(webgpu_context::sha256_context));
        digest_buffer =
            context.make_device_buffer(num_instances * sizeof(digest_type));
        state_binding =
            context.bind_sha256_context(state_buffer, digest_buffer);

        context.sha256_digest_init(state_binding);
    }

    digest_type finish() {
        context.sha256_digest_final(state_binding);
        context.device_synchronize();

        const auto digests = context.copy_to_host<digest_type>(digest_buffer);
        BOOST_REQUIRE_EQUAL(digests.size(), num_instances);
        return digests.front();
    }

    webgpu_context context;
    webgpu::buffer_view state_buffer;
    webgpu::buffer_view digest_buffer;
    webgpu::buffer_binding state_binding;
};

void check_digest(const digest_type& actual, const digest_type& expected) {
    BOOST_CHECK_EQUAL_COLLECTIONS(
        actual.begin(), actual.end(), expected.begin(), expected.end());
}

} // namespace

BOOST_FIXTURE_TEST_CASE(empty_input_uses_canonical_byte_order, sha256_fixture)
{
    constexpr digest_type expected {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    };

    check_digest(finish(), expected);
}

BOOST_FIXTURE_TEST_CASE(input_words_match_cpu_hash, sha256_fixture)
{
    constexpr std::array<uint32_t, 8> input {
        0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f,
        0x10111213, 0x14151617, 0x18191a1b, 0x1c1d1e1f,
    };

    auto input_buffer = context.make_device_buffer(sizeof(input));
    context.write_buffer(input_buffer, input.data(), input.size());
    auto input_binding = context.bind_sha256_buffer(input_buffer);
    context.sha256_digest_update(state_binding, input_binding);

    vm::zkp::sha256 cpu_hash;
    cpu_hash << input;
    auto cpu_digest = cpu_hash.flush_digest();
    const auto gpu_digest = finish();

    BOOST_CHECK_EQUAL_COLLECTIONS(gpu_digest.begin(),
                                  gpu_digest.end(),
                                  cpu_digest.begin(),
                                  cpu_digest.end());
}

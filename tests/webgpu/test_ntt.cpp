#define BOOST_TEST_MODULE WebGPU_NTT_Tests

#include <boost/test/data/test_case.hpp>
#include <boost/test/included/unit_test.hpp>

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <numeric>
#include <vector>

#include <gmpxx.h>
#include <ligetron/webgpu/device_bignum.hpp>
#include <ligetron/webgpu/device_context.hpp>
#include <ligetron/webgpu/ntt_context.hpp>

using namespace ligero::webgpu;
namespace fs = std::filesystem;

struct WebGpuFixtureU256 {
    device_context device;
    WGPUShaderModule ntt_shader;
    const size_t degree = 8192;
    std::unique_ptr<ntt_context<device_uint256_t>> ntt;

    // Hardcoded parameters from your requirements
    const mpz_class p{
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"};
    const mpz_class root{
        "0x2ad9021ed07c42ab19f77c5cf2cbd2deb135ea330f1b1573bd08d99309c4bb7d"};

    WebGpuFixtureU256() {
        device.device_init();
        ntt_shader =
            load_shader(device.device(),
                        fs::path(PROJECT_ROOT_DIR) / "shader" / "bignum.wgsl");
        ntt = std::make_unique<ntt_context<device_uint256_t>>(
            &device, ntt_shader, degree, root, p);
    }

    // Helper: Create a flat buffer of 0s
    std::vector<uint32_t> create_zeros(size_t degree) {
        return std::vector<uint32_t>(8 * degree, 0);
    }

    std::vector<uint32_t> create_ones(size_t degree) {
        std::vector<uint32_t> input(8 * degree, 0);
        for (size_t i = 0; i < input.size(); i += 8) {
            input[i] = 1;
        }
        return input;
    }

    // Helper: Create a flat buffer representing mathematical {1, 0, 0...}
    // This is the "DC Component" input
    std::vector<uint32_t> create_unit_impulse(size_t degree) {
        std::vector<uint32_t> data(8 * degree, 0);
        data[0] = 1; // Set the lowest limb of the first element to 1
        return data;
    }
};

BOOST_FIXTURE_TEST_SUITE(NTT_Kernels, WebGpuFixtureU256)

// ============================================================================
// Test Case 1: Forward Kernel - Math Properties
// ============================================================================
// Tests "Identity" and "DC Component" properties which are easy to verify
// without a CPU reference implementation.

BOOST_AUTO_TEST_CASE(Forward_Special_Cases) {

    // --- Case A: Zero Vector ---
    // NTT({0, 0...}) should be {0, 0...}
    {
        auto zero_input = create_zeros(degree);
        auto buf        = device.make_device_buffer(32 * degree);
        device.write_buffer(buf, zero_input.data(), zero_input.size());

        auto bind = ntt->bind_buffer(buf);
        ntt->forward(bind, degree / 2);

        auto result = device.template copy_to_host<uint32_t>(buf);

        BOOST_TEST(zero_input == result, boost::test_tools::per_element());
    }

    // --- Case B: Unit Impulse (DC Component) ---
    // NTT({1, 0, 0...}) should be {1, 1, 1...}
    // This tests that the value 1 is distributed across all frequencies.
    {
        auto impulse_input = create_unit_impulse(degree);
        auto buf           = device.make_device_buffer(32 * degree);
        device.write_buffer(buf, impulse_input.data(), impulse_input.size());

        auto bind = ntt->bind_buffer(buf);
        ntt->forward(bind, degree / 2); // Run Kernel

        auto result = device.template copy_to_host<uint32_t>(buf);

        auto reference = create_ones(degree);

        BOOST_TEST(result == reference, boost::test_tools::per_element());
    }
}

BOOST_AUTO_TEST_CASE(Inverse_Special_Cases) {
    // --- Case A: Zero Vector ---
    // Inverse({0, 0...}) should be {0, 0...}
    {
        auto zero_input = create_zeros(degree);
        auto buf        = device.make_device_buffer(32 * degree);
        device.write_buffer(buf, zero_input.data(), zero_input.size());

        auto bind = ntt->bind_buffer(buf);
        ntt->inverse(bind, degree / 2);

        auto result = device.template copy_to_host<uint32_t>(buf);

        BOOST_TEST(zero_input == result, boost::test_tools::per_element());
    }

    // --- Case B: Constant Vector (All Ones) ---
    // Inverse({1, 1, 1...}) should be {1, 0, 0...} (Unit Impulse)
    // This works because the sum of roots cancels out to 0 everywhere except
    // index 0. At index 0, they sum to N, which is then multiplied by N^-1,
    // resulting in 1.
    {
        // 1. Create input of {1, 1, 1...}
        auto constant_input = create_ones(degree);

        auto buf = device.make_device_buffer(32 * degree);
        device.write_buffer(buf, constant_input.data(), constant_input.size());

        auto bind = ntt->bind_buffer(buf);
        ntt->inverse(bind, degree / 2);

        auto result = device.template copy_to_host<uint32_t>(buf);

        // 2. Create expected output: {1, 0, 0...}
        auto expected_impulse = create_unit_impulse(degree);

        // 3. Verify
        BOOST_TEST(expected_impulse == result,
                   boost::test_tools::per_element());
    }
}

// ============================================================================
// Test Case 3: Round Trip Consistency
// ============================================================================
// Uses the "iota" data from your manual test to verify that Inverse(Forward(x))
// == x. This effectively tests the Inverse kernel relative to the Forward
// kernel.

BOOST_AUTO_TEST_CASE(Round_Trip_Iota) {
    // 1. Prepare Data (std::iota as per manual test)
    std::vector<uint32_t> input_data(8 * degree);
    std::iota(input_data.begin(), input_data.end(), 1);

    // 2. Upload
    auto buf = device.make_device_buffer(32 * degree);
    device.write_buffer(buf, input_data.data(), input_data.size());

    // 3. Execute
    auto bind = ntt->bind_buffer(buf);

    // Forward
    ntt->forward(bind, degree / 2);

    // Inverse
    ntt->inverse(bind, degree / 2);

    // 4. Download
    auto result = device.template copy_to_host<uint32_t>(buf);

    BOOST_TEST(input_data == result, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_SUITE_END()

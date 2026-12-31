// SPDX-License-Identifier: MIT
#include "../helper_process.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void check(bool condition, const char* message) {
    if (!condition) { throw std::runtime_error(message); }
}

bridge::Probe parse(const std::string& value) {
    return bridge::parse_probe(std::vector<unsigned char>(value.begin(), value.end()));
}

void rejected(const std::string& value) {
    bool failed = false;
    try { static_cast<void>(parse(value)); } catch (const std::exception&) { failed = true; }
    check(failed, "Malformed helper JSON accepted");
}

} // namespace

int main(int argc, char** argv) {
    std::filesystem::path config;
    try {
        check(argc == 2, "Usage: provider-boundaries FAKE_HELPER");
        const auto probe = parse("{\"available\":true,\"label\":\"Test\\u00e9\\ud83d\\udd11\",\"identity\":\"fixture.identity\"}\n");
        check(probe.available && probe.identity == "fixture.identity", "Parse probe fields");
        check(probe.label == "Test\xc3\xa9\xf0\x9f\x94\x91", "Decode Unicode surrogate pair");
        rejected("{\"available\":true,\"available\":false,\"label\":\"\",\"identity\":\"x\"}");
        rejected("{\"available\":true,\"label\":\"\",\"identity\":\"\"}");
        rejected("{\"available\":false,\"label\":\"\\ud800\",\"identity\":\"\"}");
        rejected("{\"available\":false,\"label\":\"\\u0000\",\"identity\":\"\"}");
        rejected("{\"available\":true,\"label\":\"\",\"identity\":\"x\"} trailing");
        rejected("{\"available\":true,\"label\":\"\",\"identity\":\"x\",}");
        const unsigned char pin[] = {'a', '"', '\\', '\n'};
        auto request = bridge::unlock_request(pin, sizeof(pin), "fixture.identity");
        check(request == "{\"pin\":\"a\\\"\\\\\\u000a\",\"identity\":\"fixture.identity\"}\n", "Escape PIN without command-line interpolation");
        bridge::wipe(request.data(), request.size());

        const auto tick = std::chrono::high_resolution_clock::now().time_since_epoch().count();
        config = std::filesystem::temp_directory_path() / ("piv-age-helper-test-" + std::to_string(tick) + ".json");
        std::ofstream(config, std::ios::binary) << "hang";
        const unsigned char test_pin[] = "test-pin";
        const auto started = std::chrono::steady_clock::now();
        auto response = bridge::run_helper(std::filesystem::absolute(argv[1]), config, "unlock",
            bridge::unlock_request(test_pin, sizeof(test_pin) - 1, "fixture.identity"), 64, std::chrono::seconds(1));
        check(response.timed_out && response.exit_code != 0, "Terminate expired helper operation");
        check(std::chrono::steady_clock::now() - started < std::chrono::seconds(5), "Helper timeout is bounded");
        std::filesystem::remove(config);
        std::cout << "Provider JSON and helper timeout boundary tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::error_code ignored;
        if (!config.empty()) { std::filesystem::remove(config, ignored); }
        std::cerr << error.what() << '\n';
        return 1;
    }
}

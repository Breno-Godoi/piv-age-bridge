// SPDX-License-Identifier: MIT
#pragma once

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace bridge {

void wipe(void* memory, std::size_t length) noexcept;

struct ProcessResult {
    int exit_code = -1;
    bool timed_out = false;
    bool overflow = false;
    std::vector<unsigned char> output;

    ProcessResult() = default;
    ProcessResult(const ProcessResult&) = delete;
    ProcessResult& operator=(const ProcessResult&) = delete;
    ProcessResult(ProcessResult&&) noexcept = default;
    ~ProcessResult() { wipe(output.data(), output.size()); }
};

// input may contain a PIN. It is cleared after writing and on every failure.
ProcessResult run_helper(const std::filesystem::path& executable,
                         const std::filesystem::path& config,
                         const std::string& command,
                         std::string input,
                         std::size_t output_limit,
                         std::chrono::seconds timeout);

std::filesystem::path module_directory();
std::filesystem::path configured_bridge();

struct Probe {
    bool available = false;
    std::string label;
    std::string identity;
};

Probe parse_probe(const std::vector<unsigned char>& bytes);
std::string unlock_request(const unsigned char* pin, std::size_t length,
                           const std::string& identity);

} // namespace bridge

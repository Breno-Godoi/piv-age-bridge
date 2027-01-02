// SPDX-License-Identifier: MIT
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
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

struct PinChannel {
    std::string name;
    std::uint32_t server_pid = 0;
    bool enabled() const { return !name.empty() && server_pid != 0; }
};

struct PinReply {
    bool cancelled = false;
    std::vector<unsigned char> pin;
    PinReply() = default;
    PinReply(const PinReply&) = delete;
    PinReply& operator=(const PinReply&) = delete;
    PinReply(PinReply&&) noexcept = default;
    ~PinReply() { wipe(pin.data(), pin.size()); }
};

PinChannel configured_pin_channel();
std::string pin_prompt_request(const std::string& identity, const std::string& label);
PinReply parse_pin_reply(const std::vector<unsigned char>& bytes);
PinReply request_pin(const PinChannel& channel, const std::string& identity,
                     const std::string& label,
                     std::chrono::seconds timeout = std::chrono::seconds(30));

} // namespace bridge

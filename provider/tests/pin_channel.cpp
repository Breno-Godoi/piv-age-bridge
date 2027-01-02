// SPDX-License-Identifier: MIT
#include "../helper_process.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <chrono>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

void check(bool condition, const char* message) {
    if (!condition) { throw std::runtime_error(message); }
}

struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE input = nullptr) : value(input) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) { CloseHandle(value); } }
};

std::vector<unsigned char> bytes(const std::string& value) { return {value.begin(), value.end()}; }

void rejects(const std::string& value) {
    bool failed = false;
    try { static_cast<void>(bridge::parse_pin_reply(bytes(value))); }
    catch (const std::exception&) { failed = true; }
    check(failed, "Invalid PIN response was accepted");
}

bool identification_only(HANDLE pipe) {
    if (!ImpersonateNamedPipeClient(pipe)) { return false; }
    Handle token;
    const BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token.value);
    SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
    DWORD length = 0;
    const BOOL queried = opened && GetTokenInformation(token.value, TokenImpersonationLevel,
        &level, sizeof(level), &length);
    RevertToSelf();
    return queried && length == sizeof(level) && level == SecurityIdentification;
}

class Server {
public:
    std::string name;
    bool identification = false;
    std::string received;

    Server(std::string response, DWORD pause = 0, bool allow_early_disconnect = false) {
        static unsigned sequence = 0;
        name = "piv-age-channel-test-" + std::to_string(GetCurrentProcessId()) + "-" +
            std::to_string(GetTickCount64()) + "-" + std::to_string(++sequence);
        const std::wstring path = L"\\\\.\\pipe\\" + std::wstring(name.begin(), name.end());
        pipe_ = CreateNamedPipeW(path.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, 16384, 16384, 0, nullptr);
        check(pipe_ != INVALID_HANDLE_VALUE, "Create synthetic local pipe");
        thread_ = std::thread([this, response = std::move(response), pause, allow_early_disconnect] {
            try {
                if (!ConnectNamedPipe(pipe_, nullptr)) {
                    const DWORD error = GetLastError();
                    // A client that rejects our PID can close before this
                    // thread reaches ConnectNamedPipe. No request was sent.
                    if (error == ERROR_NO_DATA && allow_early_disconnect) { DisconnectNamedPipe(pipe_); return; }
                    if (error != ERROR_PIPE_CONNECTED) {
                        throw std::runtime_error("Connect synthetic local pipe: Windows error " + std::to_string(error));
                    }
                }
                char buffer[256];
                DWORD count = 0;
                while (ReadFile(pipe_, buffer, sizeof(buffer), &count, nullptr) && count) {
                    received.append(buffer, count);
                    if (received.find('\n') != std::string::npos) { break; }
                    check(received.size() <= 8192, "Bound synthetic request");
                }
                if (!received.empty()) { identification = identification_only(pipe_); }
                if (pause) { Sleep(pause); }
                if (!response.empty()) {
                    DWORD written = 0;
                    WriteFile(pipe_, response.data(), static_cast<DWORD>(response.size()), &written, nullptr);
                    FlushFileBuffers(pipe_);
                }
            } catch (...) { failure_ = std::current_exception(); }
            DisconnectNamedPipe(pipe_);
        });
    }

    ~Server() {
        // The test client always connects; this only cancels the test's own worker.
        if (thread_.joinable()) { thread_.join(); }
        if (pipe_ != INVALID_HANDLE_VALUE) { CloseHandle(pipe_); }
    }

    void finish() {
        if (thread_.joinable()) { thread_.join(); }
        if (failure_) { std::rethrow_exception(failure_); }
    }

    bridge::PinChannel channel() const { return {name, GetCurrentProcessId()}; }

private:
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    std::thread thread_;
    std::exception_ptr failure_;
};

void reject_request(const bridge::PinChannel& channel) {
    bool failed = false;
    try { static_cast<void>(bridge::request_pin(channel, "identities/fixture.txt", "Test key", std::chrono::seconds(1))); }
    catch (const std::exception&) { failed = true; }
    check(failed, "Untrusted/unresponsive PIN channel was accepted");
}

} // namespace

int main() {
    try {
        auto accepted = bridge::parse_pin_reply(bytes("{\"version\":1,\"pin\":\"123456\"}\n"));
        check(accepted.pin.size() == 6 && !accepted.cancelled, "Parse synthetic PIN");
        auto cancelled = bridge::parse_pin_reply(bytes("{\"cancel\":true,\"version\":1}\n"));
        check(cancelled.cancelled && cancelled.pin.empty(), "Parse explicit cancellation");
        rejects("{\"version\":2,\"pin\":\"123456\"}");
        rejects("{\"version\":10,\"pin\":\"123456\"}");
        rejects("{\"version\":1,\"pin\":\"\"}");
        rejects("{\"version\":1,\"pin\":\"\\u0000\"}");
        rejects("{\"version\":1,\"pin\":\"123456\",\"cancel\":true}");
        rejects("{\"version\":1,\"cancel\":false}");
        rejects("{\"version\":1,\"pin\":\"123456\",\"pin\":\"other\"}");
        rejects("{\"version\":1,\"pin\":\"123456\",\"extra\":true}");
        rejects("{\"version\":1,\"pin\":\"" + std::string(129, 'x') + "\"}");
        rejects("{\"version\":1,\"pin\":\"\xc0\x80\"}");
        rejects("{\"version\":1,\"cancel\":true}\n{\"version\":1,\"pin\":\"123456\"}");

        {
            Server server("{\"version\":1,\"pin\":\"123456\"}\n");
            auto reply = bridge::request_pin(server.channel(), "identities/fixture.txt", "Test \"key\"", std::chrono::seconds(2));
            server.finish();
            check(reply.pin.size() == 6 && !reply.cancelled, "Receive PIN through local private channel");
            check(server.identification, "Client restricts server to SecurityIdentification");
            check(server.received == "{\"version\":1,\"identity\":\"identities/fixture.txt\",\"label\":\"Test \\\"key\\\"\"}\n", "Send only selected identity metadata");
        }
        {
            Server server("{\"version\":1,\"cancel\":true}\n");
            auto reply = bridge::request_pin(server.channel(), "identities/fixture.txt", "Test key", std::chrono::seconds(2));
            server.finish();
            check(reply.cancelled && reply.pin.empty(), "Cancel without a PIN");
        }
        {
            Server server("", 0, true);
            auto channel = server.channel();
            ++channel.server_pid;
            reject_request(channel);
            server.finish();
            check(server.received.empty(), "Reject server PID before sending request metadata");
        }
        {
            Server server("{\"version\":1,\"cancel\":true}\n", 1500);
            const auto start = std::chrono::steady_clock::now();
            reject_request(server.channel());
            const auto elapsed = std::chrono::steady_clock::now() - start;
            server.finish();
            check(elapsed >= std::chrono::milliseconds(800) && elapsed < std::chrono::seconds(3), "Bound stalled response timeout");
        }
        {
            Server server(std::string(8193, 'x') + "\n");
            reject_request(server.channel());
            server.finish();
        }
        std::cout << "Protected PIN channel protocol, PID binding, identification scope, cancellation, and timeout tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

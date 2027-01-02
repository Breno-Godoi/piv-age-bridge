// SPDX-License-Identifier: MIT
#include "helper_process.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <limits>
#include <stdexcept>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace bridge {
namespace {

#ifdef _WIN32
class Handle {
public:
    explicit Handle(HANDLE value = nullptr) : value_(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { if (value_ && value_ != INVALID_HANDLE_VALUE) { CloseHandle(value_); } }
    HANDLE get() const { return value_; }
private:
    HANDLE value_;
};

std::wstring environment(const wchar_t* name) {
    SetLastError(ERROR_SUCCESS);
    const DWORD count = GetEnvironmentVariableW(name, nullptr, 0);
    if (!count) {
        if (GetLastError() == ERROR_ENVVAR_NOT_FOUND) { return {}; }
        // Empty/invalid explicitly supplied channel settings must not select legacy UI.
        throw std::runtime_error("Invalid PIN channel environment");
    }
    if (count > 256) { throw std::runtime_error("Invalid PIN channel environment"); }
    std::wstring value(count, L'\0');
    const DWORD length = GetEnvironmentVariableW(name, value.data(), count);
    if (!length || length >= count) { throw std::runtime_error("Invalid PIN channel environment"); }
    value.resize(length);
    return value;
}

DWORD remaining(std::chrono::steady_clock::time_point deadline) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
    if (left <= 0) { throw std::runtime_error("PIN channel timed out"); }
    return static_cast<DWORD>(std::min<long long>(left + 1, MAXDWORD - 1));
}

DWORD pipe_io(HANDLE pipe, void* memory, DWORD count, bool writing,
              std::chrono::steady_clock::time_point deadline) {
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event.get()) { throw std::runtime_error("Cannot wait for PIN channel"); }
    OVERLAPPED operation{};
    operation.hEvent = event.get();
    DWORD transferred = 0;
    const BOOL immediate = writing ? WriteFile(pipe, memory, count, &transferred, &operation)
                                   : ReadFile(pipe, memory, count, &transferred, &operation);
    if (!immediate) {
        if (GetLastError() != ERROR_IO_PENDING) { throw std::runtime_error("PIN channel disconnected"); }
        DWORD wait = WAIT_FAILED;
        try { wait = WaitForSingleObject(event.get(), remaining(deadline)); }
        catch (...) {
            CancelIoEx(pipe, &operation);
            GetOverlappedResult(pipe, &operation, &transferred, TRUE);
            throw;
        }
        if (wait != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &operation);
            GetOverlappedResult(pipe, &operation, &transferred, TRUE);
            throw std::runtime_error("PIN channel timed out");
        }
        if (!GetOverlappedResult(pipe, &operation, &transferred, FALSE)) {
            throw std::runtime_error("PIN channel disconnected");
        }
    }
    return transferred;
}

struct Response {
    std::array<unsigned char, 512> chunk{};
    std::vector<unsigned char> bytes;
    Response() { bytes.reserve(8192); }
    ~Response() { wipe(chunk.data(), chunk.size()); wipe(bytes.data(), bytes.size()); }
};
#endif

} // namespace

PinChannel configured_pin_channel() {
#ifdef _WIN32
    const auto name = environment(L"PIV_AGE_BRIDGE_PIN_PIPE");
    const auto pid = environment(L"PIV_AGE_BRIDGE_UI_PID");
    if (name.empty() && pid.empty()) { return {}; }
    if (name.empty() || name.size() > 128 || pid.empty() || pid.size() > 10) {
        throw std::runtime_error("Invalid PIN channel configuration");
    }
    PinChannel result;
    for (wchar_t value : name) {
        if (!((value >= L'a' && value <= L'z') || (value >= L'A' && value <= L'Z') ||
              (value >= L'0' && value <= L'9') || value == L'-' || value == L'_' || value == L'.')) {
            throw std::runtime_error("Invalid local PIN pipe name");
        }
        result.name.push_back(static_cast<char>(value));
    }
    std::uint64_t number = 0;
    for (wchar_t value : pid) {
        if (value < L'0' || value > L'9') { throw std::runtime_error("Invalid PIN window process"); }
        number = number * 10 + static_cast<unsigned>(value - L'0');
    }
    if (!number || number > std::numeric_limits<std::uint32_t>::max()) {
        throw std::runtime_error("Invalid PIN window process");
    }
    result.server_pid = static_cast<std::uint32_t>(number);
    return result;
#else
    if (std::getenv("PIV_AGE_BRIDGE_PIN_PIPE") || std::getenv("PIV_AGE_BRIDGE_UI_PID")) {
        throw std::runtime_error("GUI PIN channel is currently Windows-only");
    }
    return {};
#endif
}

PinReply request_pin(const PinChannel& channel, const std::string& identity,
                     const std::string& label, std::chrono::seconds timeout) {
#ifdef _WIN32
    if (!channel.enabled() || timeout.count() <= 0 || timeout > std::chrono::seconds(30)) {
        throw std::runtime_error("Invalid PIN channel request");
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    const std::wstring path = L"\\\\.\\pipe\\" + std::wstring(channel.name.begin(), channel.name.end());
    HANDLE opened = INVALID_HANDLE_VALUE;
    while (opened == INVALID_HANDLE_VALUE) {
        remaining(deadline);
        opened = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (opened != INVALID_HANDLE_VALUE) { break; }
        const DWORD error = GetLastError();
        if (error != ERROR_PIPE_BUSY && error != ERROR_FILE_NOT_FOUND) {
            throw std::runtime_error("Cannot connect to PIN window");
        }
        if (error == ERROR_PIPE_BUSY) {
            if (!WaitNamedPipeW(path.c_str(), remaining(deadline)) && GetLastError() != ERROR_SEM_TIMEOUT) {
                throw std::runtime_error("Cannot connect to PIN window");
            }
        } else { Sleep(std::min<DWORD>(remaining(deadline), 25)); }
    }
    Handle pipe(opened);
    ULONG server = 0;
    if (!GetNamedPipeServerProcessId(pipe.get(), &server) || server != channel.server_pid) {
        throw std::runtime_error("PIN window process did not match");
    }
    const auto request = pin_prompt_request(identity, label);
    std::size_t sent = 0;
    while (sent < request.size()) {
        const DWORD count = pipe_io(pipe.get(), const_cast<char*>(request.data() + sent),
            static_cast<DWORD>(request.size() - sent), true, deadline);
        if (!count) { throw std::runtime_error("PIN channel disconnected"); }
        sent += count;
    }
    Response response;
    while (true) {
        const DWORD count = pipe_io(pipe.get(), response.chunk.data(),
            static_cast<DWORD>(response.chunk.size()), false, deadline);
        if (!count || count > 8192 - response.bytes.size()) { throw std::runtime_error("Invalid PIN response framing"); }
        response.bytes.insert(response.bytes.end(), response.chunk.begin(), response.chunk.begin() + count);
        if (std::find(response.chunk.begin(), response.chunk.begin() + count, '\n') != response.chunk.begin() + count) {
            return parse_pin_reply(response.bytes);
        }
    }
#else
    static_cast<void>(channel); static_cast<void>(identity);
    static_cast<void>(label); static_cast<void>(timeout);
    throw std::runtime_error("GUI PIN channel is currently Windows-only");
#endif
}

} // namespace bridge

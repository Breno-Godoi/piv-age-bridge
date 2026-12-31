// SPDX-License-Identifier: MIT
#include "helper_process.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <stdexcept>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace bridge {
namespace {

char module_anchor;

struct WipeString {
    std::string& text;
    ~WipeString() { wipe(text.data(), text.size()); }
};

void append_output(ProcessResult& result, const unsigned char* bytes,
                   std::size_t count, std::size_t limit) {
    const auto room = limit - result.output.size();
    const auto keep = count < room ? count : room;
    result.output.insert(result.output.end(), bytes, bytes + keep);
    if (keep != count) { result.overflow = true; }
}

#ifdef _WIN32

class Handle {
public:
    Handle() = default;
    explicit Handle(HANDLE value) : value_(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { reset(); }
    HANDLE get() const { return value_; }
    HANDLE* receive() { reset(); return &value_; }
    void reset(HANDLE value = nullptr) {
        if (value_ && value_ != INVALID_HANDLE_VALUE) { CloseHandle(value_); }
        value_ = value;
    }
private:
    HANDLE value_ = nullptr;
};

std::wstring quote_argument(const std::wstring& argument) {
    std::wstring result = L"\"";
    std::size_t backslashes = 0;
    for (wchar_t value : argument) {
        if (value == L'\\') { ++backslashes; continue; }
        if (value == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
        } else { result.append(backslashes, L'\\'); }
        backslashes = 0;
        result.push_back(value);
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}

class StartupAttributes {
public:
    explicit StartupAttributes(const std::array<HANDLE, 3>& handles) {
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        storage_.resize(bytes);
        list_ = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
        if (!InitializeProcThreadAttributeList(list_, 1, 0, &bytes)) {
            list_ = nullptr;
            throw std::runtime_error("Cannot initialize helper process handles");
        }
        if (!UpdateProcThreadAttribute(list_, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                const_cast<HANDLE*>(handles.data()), sizeof(handles), nullptr, nullptr)) {
            DeleteProcThreadAttributeList(list_);
            list_ = nullptr;
            throw std::runtime_error("Cannot isolate helper process handles");
        }
    }
    ~StartupAttributes() { if (list_) { DeleteProcThreadAttributeList(list_); } }
    LPPROC_THREAD_ATTRIBUTE_LIST get() const { return list_; }
private:
    std::vector<unsigned char> storage_;
    LPPROC_THREAD_ATTRIBUTE_LIST list_ = nullptr;
};

#else

class Descriptor {
public:
    Descriptor() = default;
    explicit Descriptor(int value) : value_(value) {}
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    ~Descriptor() { reset(); }
    int get() const { return value_; }
    void reset(int value = -1) { if (value_ >= 0) { close(value_); } value_ = value; }
private:
    int value_ = -1;
};

#endif

} // namespace

void wipe(void* memory, std::size_t length) noexcept {
#ifdef _WIN32
    if (memory && length) { SecureZeroMemory(memory, length); }
#else
    auto bytes = static_cast<volatile unsigned char*>(memory);
    for (std::size_t index = 0; index < length; ++index) { bytes[index] = 0; }
#endif
}

std::filesystem::path module_directory() {
#ifdef _WIN32
    HMODULE module = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&module_anchor), &module)) {
        throw std::runtime_error("Cannot locate provider module");
    }
    std::wstring path(32768, L'\0');
    const DWORD count = GetModuleFileNameW(module, path.data(), static_cast<DWORD>(path.size()));
    if (!count || count == path.size()) { throw std::runtime_error("Cannot locate provider module"); }
    path.resize(count);
    return std::filesystem::path(path).parent_path();
#else
    Dl_info info{};
    if (!dladdr(&module_anchor, &info) || !info.dli_fname) {
        throw std::runtime_error("Cannot locate provider module");
    }
    return std::filesystem::canonical(info.dli_fname).parent_path();
#endif
}

std::filesystem::path configured_bridge() {
#ifdef _WIN32
    const DWORD count = GetEnvironmentVariableW(L"PIV_AGE_BRIDGE_CONFIG", nullptr, 0);
    if (!count || count > 32768) { throw std::runtime_error("PIV_AGE_BRIDGE_CONFIG is missing"); }
    std::wstring path(count, L'\0');
    const DWORD length = GetEnvironmentVariableW(L"PIV_AGE_BRIDGE_CONFIG", path.data(), count);
    if (!length || length >= count) { throw std::runtime_error("PIV_AGE_BRIDGE_CONFIG is invalid"); }
    path.resize(length);
    const std::filesystem::path result(path);
#else
    const char* path = std::getenv("PIV_AGE_BRIDGE_CONFIG");
    if (!path || !*path) { throw std::runtime_error("PIV_AGE_BRIDGE_CONFIG is missing"); }
    const std::filesystem::path result(path);
#endif
    if (!result.is_absolute() || !std::filesystem::is_regular_file(result)) {
        throw std::runtime_error("PIV_AGE_BRIDGE_CONFIG must name an existing absolute file");
    }
    return result;
}

ProcessResult run_helper(const std::filesystem::path& executable,
                         const std::filesystem::path& config,
                         const std::string& command,
                         std::string input,
                         std::size_t output_limit,
                         std::chrono::seconds timeout) {
    WipeString clear_input{input};
    if (input.size() > 8192 || output_limit > 16384 || timeout.count() <= 0 ||
        !executable.is_absolute() || !config.is_absolute()) {
        throw std::runtime_error("Invalid helper request");
    }
    ProcessResult result;
    result.output.reserve(output_limit);

#ifdef _WIN32
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    Handle child_input, parent_input, parent_output, child_output;
    if (!CreatePipe(child_input.receive(), parent_input.receive(), &security, 8192) ||
        !CreatePipe(parent_output.receive(), child_output.receive(), &security, 0) ||
        !SetHandleInformation(parent_input.get(), HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(parent_output.get(), HANDLE_FLAG_INHERIT, 0)) {
        throw std::runtime_error("Cannot create helper pipes");
    }
    Handle errors(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (errors.get() == INVALID_HANDLE_VALUE) { throw std::runtime_error("Cannot isolate helper diagnostics"); }
    const std::array<HANDLE, 3> inherited{child_input.get(), child_output.get(), errors.get()};
    StartupAttributes attributes(inherited);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = child_input.get();
    startup.StartupInfo.hStdOutput = child_output.get();
    startup.StartupInfo.hStdError = errors.get();
    startup.lpAttributeList = attributes.get();
    const std::wstring wide_command(command.begin(), command.end());
    std::wstring arguments = quote_argument(executable.wstring()) + L" " + wide_command +
                             L" --config " + quote_argument(config.wstring());
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job.get() || !SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation,
                                              &limits, sizeof(limits))) {
        throw std::runtime_error("Cannot contain helper process");
    }
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(executable.c_str(), arguments.data(), nullptr, nullptr, TRUE,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
            nullptr, executable.parent_path().c_str(), &startup.StartupInfo, &child)) {
        throw std::runtime_error("Cannot start bundled key helper");
    }
    Handle process(child.hProcess), thread(child.hThread);
    if (!AssignProcessToJobObject(job.get(), process.get())) {
        TerminateProcess(process.get(), 1);
        WaitForSingleObject(process.get(), INFINITE);
        throw std::runtime_error("Cannot contain bundled key helper");
    }
    child_input.reset();
    child_output.reset();
    errors.reset();
    std::thread reader;
    try {
        reader = std::thread([&] {
            std::array<unsigned char, 4096> buffer{};
            DWORD bytes = 0;
            while (ReadFile(parent_output.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &bytes, nullptr) && bytes) {
                append_output(result, buffer.data(), bytes, output_limit);
            }
            wipe(buffer.data(), buffer.size());
        });
        ResumeThread(thread.get());
        DWORD sent = 0;
        const bool wrote = input.empty() ||
            (WriteFile(parent_input.get(), input.data(), static_cast<DWORD>(input.size()), &sent, nullptr) && sent == input.size());
        wipe(input.data(), input.size());
        parent_input.reset();
        const DWORD wait = wrote ? WaitForSingleObject(process.get(), static_cast<DWORD>(timeout.count() * 1000)) : WAIT_FAILED;
        result.timed_out = wait == WAIT_TIMEOUT;
        if (wait != WAIT_OBJECT_0) { TerminateJobObject(job.get(), 1); }
        WaitForSingleObject(process.get(), INFINITE);
        DWORD code = 1;
        GetExitCodeProcess(process.get(), &code);
        result.exit_code = wrote && !result.timed_out ? static_cast<int>(code) : -1;
        // Terminate any abandoned descendants before waiting for pipe EOF.
        job.reset();
        reader.join();
    } catch (...) {
        TerminateJobObject(job.get(), 1);
        job.reset();
        WaitForSingleObject(process.get(), INFINITE);
        if (reader.joinable()) { reader.join(); }
        throw;
    }
#else
    int inputs[2], outputs[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, inputs) != 0) {
        throw std::runtime_error("Cannot create helper input");
    }
    Descriptor parent_input(inputs[0]), child_input(inputs[1]);
    if (pipe2(outputs, O_CLOEXEC) != 0) { throw std::runtime_error("Cannot create helper output"); }
    Descriptor parent_output(outputs[0]), child_output(outputs[1]);
    Descriptor errors(open("/dev/null", O_WRONLY | O_CLOEXEC));
    if (errors.get() < 0) { throw std::runtime_error("Cannot isolate helper diagnostics"); }
    const std::string executable_text = executable.string();
    const std::string config_text = config.string();
    const char* const arguments[] = {executable_text.c_str(), command.c_str(), "--config", config_text.c_str(), nullptr};
    const pid_t child = fork();
    if (child < 0) { throw std::runtime_error("Cannot start bundled key helper"); }
    if (child == 0) {
        setpgid(0, 0);
        if (dup2(child_input.get(), STDIN_FILENO) < 0 || dup2(child_output.get(), STDOUT_FILENO) < 0 ||
            dup2(errors.get(), STDERR_FILENO) < 0) { _exit(126); }
        execv(executable_text.c_str(), const_cast<char* const*>(arguments));
        _exit(127);
    }
    setpgid(child, child);
    child_input.reset(); child_output.reset(); errors.reset();
    bool wrote = true;
    std::size_t position = 0;
    while (position < input.size()) {
        const ssize_t count = send(parent_input.get(), input.data() + position, input.size() - position, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0) { wrote = false; break; }
        position += static_cast<std::size_t>(count);
    }
    wipe(input.data(), input.size());
    parent_input.reset();
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    bool eof = false;
    bool exited = false;
    int status = 0;
    std::array<unsigned char, 4096> buffer{};
    while (wrote && (!eof || !exited)) {
        if (std::chrono::steady_clock::now() >= deadline) { result.timed_out = true; break; }
        pollfd descriptor{parent_output.get(), POLLIN | POLLHUP, 0};
        const int ready = eof ? 0 : poll(&descriptor, 1, 50);
        if (ready < 0 && errno != EINTR) { break; }
        if (ready > 0 && (descriptor.revents & (POLLIN | POLLHUP))) {
            const ssize_t count = read(parent_output.get(), buffer.data(), buffer.size());
            if (count == 0) { eof = true; }
            else if (count > 0) { append_output(result, buffer.data(), static_cast<std::size_t>(count), output_limit); }
            else if (errno != EINTR) { break; }
        }
        if (!exited) {
            siginfo_t information{};
            const auto waited = waitid(P_PID, static_cast<id_t>(child), &information,
                                       WEXITED | WNOHANG | WNOWAIT);
            if (waited == 0 && information.si_pid == child) { exited = true; }
            else if (waited < 0 && errno != EINTR) { break; }
        } else if (eof) { break; }
        if (eof && !exited) { std::this_thread::sleep_for(std::chrono::milliseconds(10)); }
    }
    wipe(buffer.data(), buffer.size());
    // Keep the leader unreaped until group cleanup, so its process-group ID
    // cannot be reused by an unrelated process between exit and cleanup.
    kill(-child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    if (wrote && !result.timed_out && exited && eof && WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
    }
#endif
    return result;
}

} // namespace bridge

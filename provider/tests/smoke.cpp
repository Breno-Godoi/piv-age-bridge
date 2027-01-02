// SPDX-License-Identifier: MIT
#include "../pkcs11_abi.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <cstring>
#include <string>
#include <functional>
#include <thread>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace {

void check(bool condition, const char* description) {
    if (!condition) { throw std::runtime_error(description); }
}

void expect(CK_RV actual, CK_RV wanted, const char* description) { check(actual == wanted, description); }

struct Fixture {
    std::filesystem::path directory;
    std::filesystem::path configuration;
#ifdef _WIN32
    HMODULE module = nullptr;
#else
    void* module = nullptr;
#endif
    CK_FUNCTION_LIST_PTR functions = nullptr;

    Fixture(const std::filesystem::path& provider, const std::filesystem::path& helper) {
        const auto tick = std::chrono::high_resolution_clock::now().time_since_epoch().count();
        directory = std::filesystem::temp_directory_path() / ("piv-age-provider-test-" + std::to_string(tick));
        std::filesystem::create_directory(directory);
        configuration = directory / "fixture.json";
        mode("ready");
        const auto library = directory / provider.filename();
#ifdef _WIN32
        const auto copied_helper = directory / "piv-age-helper.exe";
#else
        const auto copied_helper = directory / "piv-age-helper";
#endif
        std::filesystem::copy_file(provider, library);
        std::filesystem::copy_file(helper, copied_helper);
#ifdef _WIN32
        check(SetEnvironmentVariableW(L"PIV_AGE_BRIDGE_CONFIG", configuration.c_str()), "Set configuration environment");
        module = LoadLibraryW(library.c_str());
        check(module != nullptr, "Load Windows provider");
        const auto get_functions = reinterpret_cast<CK_C_GetFunctionList>(GetProcAddress(module, "C_GetFunctionList"));
#else
        setenv("PIV_AGE_BRIDGE_CONFIG", configuration.c_str(), 1);
        module = dlopen(library.c_str(), RTLD_NOW | RTLD_LOCAL);
        check(module != nullptr, "Load Linux provider");
        const auto get_functions = reinterpret_cast<CK_C_GetFunctionList>(dlsym(module, "C_GetFunctionList"));
#endif
        check(get_functions != nullptr, "Find C_GetFunctionList export");
        expect(get_functions(nullptr), CKR_ARGUMENTS_BAD, "Null function table output rejected");
        expect(get_functions(&functions), CKR_OK, "Obtain function table");
        check(functions->version.major == 2 && functions->version.minor == 40, "PKCS#11 ABI version");
    }

    ~Fixture() {
        if (functions) { functions->C_Finalize(nullptr); }
#ifdef _WIN32
        if (module) { FreeLibrary(module); }
        SetEnvironmentVariableW(L"PIV_AGE_BRIDGE_CONFIG", nullptr);
#else
        if (module) { dlclose(module); }
        unsetenv("PIV_AGE_BRIDGE_CONFIG");
#endif
        std::error_code ignored;
        std::filesystem::remove_all(directory, ignored);
    }

    void mode(const std::string& name) { std::ofstream(configuration, std::ios::binary | std::ios::trunc) << name; }
};

CK_SESSION_HANDLE open(CK_FUNCTION_LIST_PTR functions) {
    CK_SESSION_HANDLE handle = 0;
    expect(functions->C_OpenSession(1, CKF_SERIAL_SESSION, nullptr, nullptr, &handle), CKR_OK, "Open read-only session");
    return handle;
}

void login(CK_FUNCTION_LIST_PTR functions, CK_SESSION_HANDLE handle) {
    unsigned char pin[] = "test-pin";
    expect(functions->C_Login(handle, CKU_USER, pin, sizeof(pin) - 1), CKR_OK, "Helper authenticates synthetic PIN");
}

void test_lifecycle(Fixture& fixture) {
    auto* functions = fixture.functions;
    CK_INFO information{};
    expect(functions->C_GetInfo(&information), CKR_CRYPTOKI_NOT_INITIALIZED, "Uninitialized state rejected");
    expect(functions->C_Initialize(nullptr), CKR_OK, "Initialize provider");
    expect(functions->C_Initialize(nullptr), CKR_CRYPTOKI_ALREADY_INITIALIZED, "Duplicate initialize rejected");
    expect(functions->C_GetInfo(&information), CKR_OK, "Read provider information");
    CK_ULONG count = 0;
    expect(functions->C_GetSlotList(CK_TRUE, nullptr, &count), CKR_OK, "Query slot count");
    check(count == 1, "One available token");
    CK_SLOT_ID slot = 0;
    count = 0;
    expect(functions->C_GetSlotList(CK_TRUE, &slot, &count), CKR_BUFFER_TOO_SMALL, "Slot buffer size checked");
    expect(functions->C_GetSlotList(CK_TRUE, &slot, &count), CKR_OK, "Read slot ID");
    check(slot == 1 && count == 1, "Stable slot identity");
    CK_TOKEN_INFO token{};
    expect(functions->C_GetTokenInfo(1, &token), CKR_OK, "Read token ABI structure");
    check(std::memcmp(token.label, "Test PIV key", 12) == 0, "Token PIN label identifies selected helper identity");
    check((token.flags & (CKF_WRITE_PROTECTED | CKF_LOGIN_REQUIRED)) == (CKF_WRITE_PROTECTED | CKF_LOGIN_REQUIRED), "Token flags");
    check(!(token.flags & CKF_PROTECTED_AUTHENTICATION_PATH), "Legacy native-PIN mode remains available");
    CK_SESSION_HANDLE invalid = 0;
    expect(functions->C_OpenSession(1, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &invalid), CKR_TOKEN_WRITE_PROTECTED, "Writable session rejected");

    const auto first = open(functions);
    CK_ATTRIBUTE value{CKA_VALUE, nullptr, 0};
    expect(functions->C_GetAttributeValue(first, 1, &value, 1), CKR_USER_NOT_LOGGED_IN, "Private keyfile is gated before PIN");
    login(functions, first);
    expect(functions->C_GetAttributeValue(first, 1, &value, 1), CKR_OK, "Query private keyfile length");
    check(value.ulValueLen == 64, "Private keyfile length is 64");
    std::array<unsigned char, 64> key{};
    value.pValue = key.data();
    value.ulValueLen = 63;
    expect(functions->C_GetAttributeValue(first, 1, &value, 1), CKR_BUFFER_TOO_SMALL, "Key output buffer checked");
    expect(functions->C_GetAttributeValue(first, 1, &value, 1), CKR_OK, "Read synthetic keyfile");
    for (std::size_t index = 0; index < key.size(); ++index) { check(key[index] == index, "Binary helper bytes preserved"); }

    CK_OBJECT_CLASS object_class = CKO_DATA;
    CK_ATTRIBUTE filter{CKA_CLASS, &object_class, sizeof(object_class)};
    expect(functions->C_FindObjectsInit(first, &filter, 1), CKR_OK, "Initialize private object discovery");
    CK_OBJECT_HANDLE object = 0;
    count = 0;
    expect(functions->C_FindObjects(first, &object, 1, &count), CKR_OK, "Find private object");
    check(count == 1 && object == 1, "One private object");
    expect(functions->C_FindObjects(first, &object, 1, &count), CKR_OK, "Exhaust private object discovery");
    check(count == 0, "Object is returned once");
    expect(functions->C_FindObjectsFinal(first), CKR_OK, "Finalize object discovery");
    expect(functions->C_DestroyObject(first, 1), CKR_TOKEN_WRITE_PROTECTED, "Object deletion rejected");
    expect(functions->C_SetAttributeValue(first, 1, &filter, 1), CKR_TOKEN_WRITE_PROTECTED, "Object mutation rejected");

    const auto second = open(functions);
    CK_SESSION_INFO session{};
    expect(functions->C_GetSessionInfo(second, &session), CKR_OK, "Read token-wide session login state");
    check(session.state == CKS_RO_USER_FUNCTIONS, "Login shared across sessions");
    expect(functions->C_CloseSession(first), CKR_OK, "Close first session");
    expect(functions->C_GetAttributeValue(second, 1, &value, 1), CKR_OK, "Key remains available to existing session");
    expect(functions->C_CloseSession(second), CKR_OK, "Close last session");
    const auto third = open(functions);
    expect(functions->C_GetAttributeValue(third, 1, &value, 1), CKR_USER_NOT_LOGGED_IN, "Closing last session clears authentication");
    login(functions, third);
    expect(functions->C_Logout(third), CKR_OK, "Explicit logout");
    expect(functions->C_GetAttributeValue(third, 1, &value, 1), CKR_USER_NOT_LOGGED_IN, "Logout clears key access");
    expect(functions->C_Finalize(nullptr), CKR_OK, "Finalize provider");
    expect(functions->C_GetSessionInfo(third, &session), CKR_CRYPTOKI_NOT_INITIALIZED, "Finalize clears sessions");
}

void test_bad_outputs(Fixture& fixture) {
    for (const auto* mode : {"short", "long", "fail"}) {
        fixture.mode(mode);
        auto* functions = fixture.functions;
        expect(functions->C_Initialize(nullptr), CKR_OK, "Initialize failure fixture");
        const auto handle = open(functions);
        unsigned char pin[] = "test-pin";
        expect(functions->C_Login(handle, CKU_USER, pin, sizeof(pin) - 1), CKR_DEVICE_ERROR, "Reject failed or non-64-byte helper output");
        CK_ATTRIBUTE value{CKA_VALUE, nullptr, 0};
        expect(functions->C_GetAttributeValue(handle, 1, &value, 1), CKR_USER_NOT_LOGGED_IN, "Failed login never exposes keyfile");
        expect(functions->C_Finalize(nullptr), CKR_OK, "Finalize failure fixture");
    }
    fixture.mode("malformed");
    auto* functions = fixture.functions;
    expect(functions->C_Initialize(nullptr), CKR_OK, "Initialize malformed probe fixture");
    CK_ULONG count = 0;
    expect(functions->C_GetSlotList(CK_TRUE, nullptr, &count), CKR_DEVICE_ERROR, "Malformed helper JSON rejected");
    expect(functions->C_Finalize(nullptr), CKR_OK, "Finalize malformed probe fixture");
    fixture.mode("unavailable");
    expect(functions->C_Initialize(nullptr), CKR_OK, "Initialize absent-key fixture");
    expect(functions->C_GetSlotList(CK_TRUE, nullptr, &count), CKR_OK, "Absent key slot enumeration");
    check(count == 0, "Absent physical key hides virtual token");
    expect(functions->C_Finalize(nullptr), CKR_OK, "Finalize absent-key fixture");
}

void test_identity_swap(Fixture& fixture) {
    fixture.mode("ready");
    auto* functions = fixture.functions;
    expect(functions->C_Initialize(nullptr), CKR_OK, "Initialize identity-selection fixture");
    const auto handle = open(functions);
    fixture.mode("swapped");
    CK_TOKEN_INFO token{};
    expect(functions->C_GetTokenInfo(1, &token), CKR_OK, "Read session-bound token information");
    check(std::memcmp(token.label, "Test PIV key", 12) == 0, "PIN dialog retains original selection");
    unsigned char pin[] = "test-pin";
    expect(functions->C_Login(handle, CKU_USER, pin, sizeof(pin) - 1), CKR_DEVICE_REMOVED, "Reject changed identity before sending PIN to unlock helper");
    CK_ATTRIBUTE value{CKA_VALUE, nullptr, 0};
    expect(functions->C_GetAttributeValue(handle, 1, &value, 1), CKR_USER_NOT_LOGGED_IN, "Swapped key never authenticates original session");
    expect(functions->C_Finalize(nullptr), CKR_OK, "Finalize identity-selection fixture");
}

#ifdef _WIN32
class PinWindow {
public:
    PinWindow(const std::string& response, std::function<void()> before_response = {}) {
        static unsigned sequence = 0;
        const auto name = L"piv-age-provider-test-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(++sequence);
        const auto path = L"\\\\.\\pipe\\" + name;
        pipe_ = CreateNamedPipeW(path.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, 16384, 16384, 0, nullptr);
        check(pipe_ != INVALID_HANDLE_VALUE, "Create synthetic PIN window pipe");
        check(SetEnvironmentVariableW(L"PIV_AGE_BRIDGE_PIN_PIPE", name.c_str()), "Set synthetic PIN channel");
        const auto pid = std::to_wstring(GetCurrentProcessId());
        check(SetEnvironmentVariableW(L"PIV_AGE_BRIDGE_UI_PID", pid.c_str()), "Set synthetic PIN window PID");
        thread_ = std::thread([this, response, before_response] {
            if (!ConnectNamedPipe(pipe_, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) { return; }
            char buffer[512];
            DWORD received = 0;
            std::string request;
            while (ReadFile(pipe_, buffer, sizeof(buffer), &received, nullptr) && received) {
                request.append(buffer, received);
                if (request.find('\n') != std::string::npos || request.size() > 8192) { break; }
            }
            request_matched_ = request.find("\"identity\":\"fixture.identity\"") != std::string::npos &&
                request.find("\"label\":\"Test PIV key\"") != std::string::npos;
            if (before_response) { before_response(); }
            DWORD sent = 0;
            WriteFile(pipe_, response.data(), static_cast<DWORD>(response.size()), &sent, nullptr);
            FlushFileBuffers(pipe_);
            DisconnectNamedPipe(pipe_);
        });
    }

    ~PinWindow() {
        if (thread_.joinable()) { thread_.join(); }
        CloseHandle(pipe_);
        SetEnvironmentVariableW(L"PIV_AGE_BRIDGE_PIN_PIPE", nullptr);
        SetEnvironmentVariableW(L"PIV_AGE_BRIDGE_UI_PID", nullptr);
    }

    void finish() {
        if (thread_.joinable()) { thread_.join(); }
        check(request_matched_, "PIN prompt identifies the pinned session key");
    }

private:
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    std::thread thread_;
    bool request_matched_ = false;
};

void test_protected_authentication(Fixture& fixture) {
    auto* functions = fixture.functions;
    for (const auto* operation : {"success", "cancel", "swap"}) {
        fixture.mode("ready");
        const bool cancel = std::strcmp(operation, "cancel") == 0;
        const bool swap = std::strcmp(operation, "swap") == 0;
        const std::string response = cancel ? "{\"version\":1,\"cancel\":true}\n" : "{\"version\":1,\"pin\":\"test-pin\"}\n";
        PinWindow window(response, swap ? std::function<void()>([&] { fixture.mode("swapped"); }) : std::function<void()>());
        expect(functions->C_Initialize(nullptr), CKR_OK, "Initialize protected-authentication mode");
        const auto handle = open(functions);
        CK_TOKEN_INFO token{};
        expect(functions->C_GetTokenInfo(1, &token), CKR_OK, "Read protected token flags");
        check(token.flags & CKF_PROTECTED_AUTHENTICATION_PATH, "Protected channel suppresses a second native PIN prompt");
        unsigned char unwanted[] = "test-pin";
        expect(functions->C_Login(handle, CKU_USER, unwanted, sizeof(unwanted) - 1), CKR_ARGUMENTS_BAD, "Configured protected channel requires a null PIN");
        const CK_RV expected = cancel ? CKR_FUNCTION_CANCELED : (swap ? CKR_DEVICE_REMOVED : CKR_OK);
        expect(functions->C_Login(handle, CKU_USER, nullptr, 0), expected, "Authenticate, cancel, or reject a post-PIN key swap");
        window.finish();
        CK_ATTRIBUTE value{CKA_VALUE, nullptr, 0};
        expect(functions->C_GetAttributeValue(handle, 1, &value, 1), cancel || swap ? CKR_USER_NOT_LOGGED_IN : CKR_OK, "Only successful channel authentication exposes keyfile");
        expect(functions->C_Finalize(nullptr), CKR_OK, "Finalize protected-authentication mode");
    }
    SetEnvironmentVariableW(L"PIV_AGE_BRIDGE_PIN_PIPE", L"configured-without-ui-pid");
    expect(functions->C_Initialize(nullptr), CKR_DEVICE_ERROR, "Partial channel configuration fails closed");
    SetEnvironmentVariableW(L"PIV_AGE_BRIDGE_PIN_PIPE", nullptr);
}
#endif

} // namespace

int main(int argc, char** argv) {
    try {
        check(argc == 3, "Usage: provider-smoke PROVIDER_LIBRARY FAKE_HELPER");
#ifdef _WIN32
        static_assert(sizeof(CK_ULONG) == 4);
        static_assert(offsetof(CK_INFO, flags) == 34);
        static_assert(offsetof(CK_FUNCTION_LIST, C_Initialize) == 2);
        static_assert(sizeof(CK_ATTRIBUTE) == 16);
#endif
        Fixture fixture(std::filesystem::absolute(argv[1]), std::filesystem::absolute(argv[2]));
        test_lifecycle(fixture);
        test_bad_outputs(fixture);
        test_identity_swap(fixture);
#ifdef _WIN32
        test_protected_authentication(fixture);
#endif
        std::cout << "Provider ABI, helper boundaries, authentication and cleanup tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

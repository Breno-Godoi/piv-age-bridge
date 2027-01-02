// SPDX-License-Identifier: MIT
#include "pkcs11_abi.hpp"
#include "helper_process.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <limits>
#include <map>
#include <mutex>
#include <new>
#include <string>

namespace {

constexpr CK_SLOT_ID slot_id = 1;
constexpr CK_OBJECT_HANDLE object_id = 1;
constexpr std::size_t key_size = 64;
constexpr std::size_t max_sessions = 64;
constexpr char object_label[] = "vault-key";

struct Session {
    std::string identity;
    std::string label;
    bool finding = false;
    bool matches = false;
    bool delivered = false;
};

struct State {
    std::mutex mutex;
    bool initialized = false;
    bool authenticated = false;
    CK_SESSION_HANDLE next_session = 1;
    std::map<CK_SESSION_HANDLE, Session> sessions;
    std::array<unsigned char, key_size> key{};
    std::filesystem::path config;
    std::filesystem::path helper;
    bridge::PinChannel pin_channel;
    bridge::Probe probe;
    std::chrono::steady_clock::time_point probe_time{};

    ~State() { bridge::wipe(key.data(), key.size()); }

    void clear_login() {
        bridge::wipe(key.data(), key.size());
        authenticated = false;
        for (auto& [handle, session] : sessions) {
            session.finding = false;
            session.matches = false;
            session.delivered = false;
        }
    }

    bool present(bool refresh = false) {
        const auto now = std::chrono::steady_clock::now();
        if (refresh || now - probe_time > std::chrono::seconds(5)) {
            auto response = bridge::run_helper(helper, config, "probe", {}, 16384,
                                               std::chrono::seconds(15));
            probe_time = now;
            probe = {};
            if (response.exit_code == 0 && !response.overflow && !response.timed_out) {
                probe = bridge::parse_probe(response.output);
            }
        }
        return probe.available;
    }
};

State state;

template<typename Function>
CK_RV guarded(Function action) noexcept {
    try {
        const std::lock_guard lock(state.mutex);
        return action();
    } catch (const std::bad_alloc&) { return CKR_HOST_MEMORY; }
    catch (...) { return CKR_DEVICE_ERROR; }
}

template<std::size_t Size>
void padded(CK_UTF8CHAR (&target)[Size], const char* value) {
    std::memset(target, ' ', Size);
    const auto length = std::strlen(value);
    auto count = std::min(length, Size);
    if (count < length) {
        // A token label may come from a UTF-8 identity filename. Keep only
        // complete code points when fitting it into the fixed Cryptoki field.
        while (count && (static_cast<unsigned char>(value[count]) & 0xc0) == 0x80) { --count; }
    }
    std::memcpy(target, value, count);
}

CK_RV require_session(CK_SESSION_HANDLE handle) {
    if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
    if (!state.sessions.contains(handle)) { return CKR_SESSION_HANDLE_INVALID; }
    return CKR_OK;
}

CK_RV initialize(CK_VOID_PTR arguments) {
    return guarded([&]() -> CK_RV {
        if (state.initialized) { return CKR_CRYPTOKI_ALREADY_INITIALIZED; }
        if (arguments) {
            const auto* options = static_cast<CK_C_INITIALIZE_ARGS_PTR>(arguments);
            if (options->pReserved) { return CKR_ARGUMENTS_BAD; }
            if (options->CreateMutex || options->DestroyMutex || options->LockMutex || options->UnlockMutex) {
                return CKR_CANT_LOCK;
            }
            if (options->flags & CKF_LIBRARY_CANT_CREATE_OS_THREADS) { return CKR_NEED_TO_CREATE_THREADS; }
        }
        state.config = bridge::configured_bridge();
        state.pin_channel = bridge::configured_pin_channel();
#ifdef _WIN32
        state.helper = bridge::module_directory() / L"piv-age-helper.exe";
#else
        state.helper = bridge::module_directory() / "piv-age-helper";
#endif
        if (!std::filesystem::is_regular_file(state.helper)) { return CKR_DEVICE_ERROR; }
        state.clear_login();
        state.sessions.clear();
        state.probe = {};
        state.probe_time = {};
        state.next_session = 1;
        state.initialized = true;
        return CKR_OK;
    });
}

CK_RV finalize(CK_VOID_PTR reserved) {
    return guarded([&]() -> CK_RV {
        if (reserved) { return CKR_ARGUMENTS_BAD; }
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        state.clear_login();
        state.sessions.clear();
        state.probe = {};
        state.config.clear();
        state.helper.clear();
        state.pin_channel = {};
        state.initialized = false;
        return CKR_OK;
    });
}

CK_RV get_info(CK_INFO_PTR information) {
    return guarded([&]() -> CK_RV {
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        if (!information) { return CKR_ARGUMENTS_BAD; }
        *information = {};
        information->cryptokiVersion = {2, 40};
        information->libraryVersion = {0, 1};
        padded(information->manufacturerID, "PIV age bridge contributors");
        padded(information->libraryDescription, "PIV age read-only keyfile bridge");
        return CKR_OK;
    });
}

CK_RV get_slots(CK_BBOOL only_present, CK_SLOT_ID_PTR slots, CK_ULONG_PTR count) {
    return guarded([&]() -> CK_RV {
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        if (!count) { return CKR_ARGUMENTS_BAD; }
        const CK_ULONG needed = !only_present || state.present() ? 1 : 0;
        if (!slots) { *count = needed; return CKR_OK; }
        if (*count < needed) { *count = needed; return CKR_BUFFER_TOO_SMALL; }
        if (needed) { slots[0] = slot_id; }
        *count = needed;
        return CKR_OK;
    });
}

CK_RV get_slot_info(CK_SLOT_ID slot, CK_SLOT_INFO_PTR information) {
    return guarded([&]() -> CK_RV {
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        if (slot != slot_id) { return CKR_SLOT_ID_INVALID; }
        if (!information) { return CKR_ARGUMENTS_BAD; }
        *information = {};
        padded(information->slotDescription, "PIV age bridge");
        padded(information->manufacturerID, "PIV age bridge contributors");
        information->flags = CKF_REMOVABLE_DEVICE | (state.present() ? CKF_TOKEN_PRESENT : 0);
        information->hardwareVersion = {0, 1};
        information->firmwareVersion = {0, 1};
        return CKR_OK;
    });
}

CK_RV get_token_info(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR information) {
    return guarded([&]() -> CK_RV {
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        if (slot != slot_id) { return CKR_SLOT_ID_INVALID; }
        if (!information) { return CKR_ARGUMENTS_BAD; }
        if (state.sessions.empty() && !state.present()) { return CKR_TOKEN_NOT_PRESENT; }
        *information = {};
        const auto& label = state.sessions.empty() ? state.probe.label : state.sessions.begin()->second.label;
        padded(information->label, label.empty() ? "PIV age bridge" : label.c_str());
        padded(information->manufacturerID, "PIV age bridge contributors");
        padded(information->model, "age-PIV");
        padded(information->serialNumber, "virtual-keyfile");
        std::memset(information->utcTime, ' ', sizeof(information->utcTime));
        information->flags = CKF_WRITE_PROTECTED | CKF_LOGIN_REQUIRED |
                             CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED;
        if (state.pin_channel.enabled()) { information->flags |= CKF_PROTECTED_AUTHENTICATION_PATH; }
        information->ulMaxSessionCount = max_sessions;
        information->ulSessionCount = static_cast<CK_ULONG>(state.sessions.size());
        information->ulMaxRwSessionCount = 0;
        information->ulRwSessionCount = 0;
        information->ulMinPinLen = 1;
        information->ulMaxPinLen = 128;
        information->ulTotalPublicMemory = CK_UNAVAILABLE_INFORMATION;
        information->ulFreePublicMemory = CK_UNAVAILABLE_INFORMATION;
        information->ulTotalPrivateMemory = CK_UNAVAILABLE_INFORMATION;
        information->ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
        information->hardwareVersion = {0, 1};
        information->firmwareVersion = {0, 1};
        return CKR_OK;
    });
}

CK_RV get_mechanisms(CK_SLOT_ID slot, CK_MECHANISM_TYPE_PTR, CK_ULONG_PTR count) {
    return guarded([&]() -> CK_RV {
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        if (slot != slot_id) { return CKR_SLOT_ID_INVALID; }
        if (!count) { return CKR_ARGUMENTS_BAD; }
        *count = 0;
        return CKR_OK;
    });
}

CK_RV get_mechanism_info(CK_SLOT_ID slot, CK_MECHANISM_TYPE, CK_MECHANISM_INFO_PTR information) {
    return guarded([&]() -> CK_RV {
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        if (slot != slot_id) { return CKR_SLOT_ID_INVALID; }
        if (!information) { return CKR_ARGUMENTS_BAD; }
        return CKR_MECHANISM_INVALID;
    });
}

CK_RV open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR, CK_NOTIFY, CK_SESSION_HANDLE_PTR handle) {
    return guarded([&]() -> CK_RV {
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        if (slot != slot_id) { return CKR_SLOT_ID_INVALID; }
        if (!handle) { return CKR_ARGUMENTS_BAD; }
        if (!(flags & CKF_SERIAL_SESSION)) { return CKR_SESSION_PARALLEL_NOT_SUPPORTED; }
        if (flags & CKF_RW_SESSION) { return CKR_TOKEN_WRITE_PROTECTED; }
        if (flags & ~(CKF_SERIAL_SESSION | CKF_RW_SESSION)) { return CKR_ARGUMENTS_BAD; }
        if (state.sessions.size() >= max_sessions || state.next_session == CK_INVALID_HANDLE) { return CKR_SESSION_COUNT; }
        if (!state.present()) { return CKR_TOKEN_NOT_PRESENT; }
        if (!state.sessions.empty() && state.sessions.begin()->second.identity != state.probe.identity) {
            return CKR_DEVICE_REMOVED;
        }
        const auto next = state.next_session++;
        Session session;
        session.identity = state.probe.identity;
        session.label = state.probe.label;
        state.sessions.emplace(next, std::move(session));
        *handle = next;
        return CKR_OK;
    });
}

CK_RV close_session(CK_SESSION_HANDLE handle) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        if (status != CKR_OK) { return status; }
        state.sessions.erase(handle);
        if (state.sessions.empty()) { state.clear_login(); }
        return CKR_OK;
    });
}

CK_RV close_all_sessions(CK_SLOT_ID slot) {
    return guarded([&]() -> CK_RV {
        if (!state.initialized) { return CKR_CRYPTOKI_NOT_INITIALIZED; }
        if (slot != slot_id) { return CKR_SLOT_ID_INVALID; }
        state.clear_login();
        state.sessions.clear();
        return CKR_OK;
    });
}

CK_RV get_session_info(CK_SESSION_HANDLE handle, CK_SESSION_INFO_PTR information) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        if (status != CKR_OK) { return status; }
        if (!information) { return CKR_ARGUMENTS_BAD; }
        *information = {};
        information->slotID = slot_id;
        information->state = state.authenticated ? CKS_RO_USER_FUNCTIONS : CKS_RO_PUBLIC_SESSION;
        information->flags = CKF_SERIAL_SESSION;
        return CKR_OK;
    });
}

CK_RV login(CK_SESSION_HANDLE handle, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG length) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        if (status != CKR_OK) { return status; }
        if (user != CKU_USER) { return CKR_USER_TYPE_INVALID; }
        if (state.authenticated) { return CKR_USER_ALREADY_LOGGED_IN; }
        if (state.pin_channel.enabled()) {
            if (pin || length) { return CKR_ARGUMENTS_BAD; }
        } else {
            if (!pin) { return CKR_ARGUMENTS_BAD; }
            if (!length || length > 128) { return CKR_PIN_LEN_RANGE; }
        }
        if (!state.present(true)) { return CKR_TOKEN_NOT_PRESENT; }
        const auto& identity = state.sessions.at(handle).identity;
        if (state.probe.identity != identity) { return CKR_DEVICE_REMOVED; }
        std::string request;
        if (state.pin_channel.enabled()) {
            auto reply = bridge::request_pin(state.pin_channel, identity, state.sessions.at(handle).label);
            if (reply.cancelled) { return CKR_FUNCTION_CANCELED; }
            // A key may be swapped while the user is typing. Never submit the
            // PIN until this session's selected identity has been checked again.
            if (!state.present(true)) { return CKR_TOKEN_NOT_PRESENT; }
            if (state.probe.identity != identity) { return CKR_DEVICE_REMOVED; }
            request = bridge::unlock_request(reply.pin.data(), reply.pin.size(), identity);
        } else { request = bridge::unlock_request(pin, length, identity); }
        auto response = bridge::run_helper(state.helper, state.config, "unlock", std::move(request),
                                           key_size, std::chrono::seconds(120));
        if (response.exit_code != 0 || response.timed_out || response.overflow || response.output.size() != key_size) {
            state.clear_login();
            // A generic error prevents VeraCrypt from automatically retrying a
            // potentially wrong PIN. Retry is an explicit user action.
            return CKR_DEVICE_ERROR;
        }
        std::copy(response.output.begin(), response.output.end(), state.key.begin());
        state.authenticated = true;
        return CKR_OK;
    });
}

CK_RV logout(CK_SESSION_HANDLE handle) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        if (status != CKR_OK) { return status; }
        if (!state.authenticated) { return CKR_USER_NOT_LOGGED_IN; }
        state.clear_login();
        return CKR_OK;
    });
}

bool attribute_matches(const CK_ATTRIBUTE& attribute) {
    if (!attribute.pValue && attribute.ulValueLen) { return false; }
    const CK_OBJECT_CLASS object_class = CKO_DATA;
    const CK_BBOOL flag = CK_TRUE;
    switch (attribute.type) {
        case CKA_CLASS:
            return attribute.ulValueLen == sizeof(object_class) &&
                   std::memcmp(attribute.pValue, &object_class, sizeof(object_class)) == 0;
        case CKA_TOKEN:
        case CKA_PRIVATE:
            return attribute.ulValueLen == sizeof(flag) &&
                   std::memcmp(attribute.pValue, &flag, sizeof(flag)) == 0;
        case CKA_LABEL:
            return attribute.ulValueLen == sizeof(object_label) - 1 &&
                   std::memcmp(attribute.pValue, object_label, sizeof(object_label) - 1) == 0;
        default: return false;
    }
}

CK_RV find_init(CK_SESSION_HANDLE handle, CK_ATTRIBUTE_PTR attributes, CK_ULONG count) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        if (status != CKR_OK) { return status; }
        if ((!attributes && count) || count > 64) { return CKR_ARGUMENTS_BAD; }
        auto& session = state.sessions.at(handle);
        if (session.finding) { return CKR_OPERATION_ACTIVE; }
        session.finding = true;
        session.matches = state.authenticated;
        session.delivered = false;
        for (CK_ULONG index = 0; index < count; ++index) {
            session.matches = session.matches && attribute_matches(attributes[index]);
        }
        return CKR_OK;
    });
}

CK_RV find_objects(CK_SESSION_HANDLE handle, CK_OBJECT_HANDLE_PTR objects, CK_ULONG maximum, CK_ULONG_PTR count) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        if (status != CKR_OK) { return status; }
        if (!count || (!objects && maximum)) { return CKR_ARGUMENTS_BAD; }
        auto& session = state.sessions.at(handle);
        if (!session.finding) { return CKR_OPERATION_NOT_INITIALIZED; }
        *count = 0;
        if (maximum && session.matches && !session.delivered && state.authenticated) {
            objects[0] = object_id;
            *count = 1;
            session.delivered = true;
        }
        return CKR_OK;
    });
}

CK_RV find_final(CK_SESSION_HANDLE handle) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        if (status != CKR_OK) { return status; }
        auto& session = state.sessions.at(handle);
        if (!session.finding) { return CKR_OPERATION_NOT_INITIALIZED; }
        session.finding = false;
        session.matches = false;
        session.delivered = false;
        return CKR_OK;
    });
}

CK_RV get_attributes(CK_SESSION_HANDLE handle, CK_OBJECT_HANDLE object,
                     CK_ATTRIBUTE_PTR attributes, CK_ULONG count) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        if (status != CKR_OK) { return status; }
        if (object != object_id) { return CKR_OBJECT_HANDLE_INVALID; }
        if (!state.authenticated) { return CKR_USER_NOT_LOGGED_IN; }
        if ((!attributes && count) || count > 64) { return CKR_ARGUMENTS_BAD; }
        CK_RV result = CKR_OK;
        const CK_OBJECT_CLASS object_class = CKO_DATA;
        const CK_BBOOL flag = CK_TRUE;
        for (CK_ULONG index = 0; index < count; ++index) {
            auto& attribute = attributes[index];
            const void* source = nullptr;
            std::size_t bytes = 0;
            switch (attribute.type) {
                case CKA_CLASS: source = &object_class; bytes = sizeof(object_class); break;
                case CKA_TOKEN:
                case CKA_PRIVATE: source = &flag; bytes = sizeof(flag); break;
                case CKA_LABEL: source = object_label; bytes = sizeof(object_label) - 1; break;
                case CKA_VALUE: source = state.key.data(); bytes = state.key.size(); break;
                default:
                    attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    result = CKR_ATTRIBUTE_TYPE_INVALID;
                    continue;
            }
            if (attribute.pValue && attribute.ulValueLen < bytes) {
                attribute.ulValueLen = static_cast<CK_ULONG>(bytes);
                if (result == CKR_OK) { result = CKR_BUFFER_TOO_SMALL; }
                continue;
            }
            if (attribute.pValue) { std::memcpy(attribute.pValue, source, bytes); }
            attribute.ulValueLen = static_cast<CK_ULONG>(bytes);
        }
        return result;
    });
}

CK_RV create_object(CK_SESSION_HANDLE handle, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        return status == CKR_OK ? CKR_TOKEN_WRITE_PROTECTED : status;
    });
}

CK_RV destroy_object(CK_SESSION_HANDLE handle, CK_OBJECT_HANDLE) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        return status == CKR_OK ? CKR_TOKEN_WRITE_PROTECTED : status;
    });
}

CK_RV set_attributes(CK_SESSION_HANDLE handle, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG) {
    return guarded([&]() -> CK_RV {
        const auto status = require_session(handle);
        return status == CKR_OK ? CKR_TOKEN_WRITE_PROTECTED : status;
    });
}

template<typename FunctionPointer> struct Unsupported;

template<typename Result, typename... Arguments>
struct Unsupported<Result (*)(Arguments...)> {
    static Result call(Arguments...) {
        return guarded([]() -> CK_RV {
            return state.initialized ? CKR_FUNCTION_NOT_SUPPORTED : CKR_CRYPTOKI_NOT_INITIALIZED;
        });
    }
};

CK_FUNCTION_LIST make_functions() {
    CK_FUNCTION_LIST functions = {
        {2, 40},
#define CK_PKCS11_FUNCTION_INFO(name) &Unsupported<CK_##name>::call,
#include "third_party/pkcs11/pkcs11f.h"
#undef CK_PKCS11_FUNCTION_INFO
    };
    functions.C_Initialize = initialize;
    functions.C_Finalize = finalize;
    functions.C_GetInfo = get_info;
    functions.C_GetFunctionList = C_GetFunctionList;
    functions.C_GetSlotList = get_slots;
    functions.C_GetSlotInfo = get_slot_info;
    functions.C_GetTokenInfo = get_token_info;
    functions.C_GetMechanismList = get_mechanisms;
    functions.C_GetMechanismInfo = get_mechanism_info;
    functions.C_OpenSession = open_session;
    functions.C_CloseSession = close_session;
    functions.C_CloseAllSessions = close_all_sessions;
    functions.C_GetSessionInfo = get_session_info;
    functions.C_Login = login;
    functions.C_Logout = logout;
    functions.C_FindObjectsInit = find_init;
    functions.C_FindObjects = find_objects;
    functions.C_FindObjectsFinal = find_final;
    functions.C_GetAttributeValue = get_attributes;
    functions.C_CreateObject = create_object;
    functions.C_DestroyObject = destroy_object;
    functions.C_SetAttributeValue = set_attributes;
    return functions;
}

} // namespace

BRIDGE_EXPORT CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR functions) {
    if (!functions) { return CKR_ARGUMENTS_BAD; }
    static CK_FUNCTION_LIST table = make_functions();
    *functions = &table;
    return CKR_OK;
}

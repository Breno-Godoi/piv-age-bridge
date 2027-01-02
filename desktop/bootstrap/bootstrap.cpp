// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <filesystem>
#include <stdexcept>
#include <string>

namespace {

std::wstring quote(const std::wstring& value) {
    std::wstring result = L"\"";
    std::size_t backslashes = 0;
    for (wchar_t character : value) {
        if (character == L'\\') { ++backslashes; continue; }
        result.append(backslashes * (character == L'"' ? 2 : 1), L'\\');
        if (character == L'"') { result.push_back(L'\\'); }
        backslashes = 0;
        result.push_back(character);
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}

void show_error(const wchar_t* message) {
    MessageBoxW(nullptr, message, L"PIV age bridge", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    try {
        std::wstring path(32768, L'\0');
        const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (!length || length >= path.size()) { throw std::runtime_error("Cannot locate launcher"); }
        path.resize(length);
        const auto root = std::filesystem::path(path).parent_path();
        const auto package = root / L".piv-age-bridge";
        const auto application = package / L"app" / L"PivAgeBridge.Desktop.exe";
        if (!std::filesystem::is_regular_file(application)) {
            show_error(L"The portable app files could not be found. Keep Open Vault.exe beside the complete .piv-age-bridge folder, then try again.");
            return 1;
        }
        // The self-contained multifile app and runtime stay on the external drive.
        // No shell, installation, environment changes, or extracted runtime are needed.
        std::wstring arguments = quote(application.wstring()) + L" --package-dir " + quote(package.wstring());
        wchar_t system_directory[MAX_PATH + 1]{};
        const UINT system_length = GetSystemDirectoryW(system_directory, MAX_PATH + 1);
        if (!system_length || system_length > MAX_PATH) { throw std::runtime_error("Cannot locate system directory"); }
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESHOWWINDOW;
        startup.wShowWindow = SW_SHOWNORMAL;
        PROCESS_INFORMATION child{};
        if (!CreateProcessW(application.c_str(), arguments.data(), nullptr, nullptr, FALSE,
                CREATE_UNICODE_ENVIRONMENT, nullptr, system_directory, &startup, &child)) {
            show_error(L"The portable app could not start. Keep its complete app folder on this drive. The app requires a supported 64-bit Windows system.");
            return 1;
        }
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
        return 0;
    } catch (...) {
        show_error(L"The portable app could not start. Reconnect the drive and check that its app files are complete.");
        return 1;
    }
}

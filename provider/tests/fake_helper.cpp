// SPDX-License-Identifier: MIT
// Synthetic helper for provider ABI tests. Contains no cryptographic material.
#include <array>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <thread>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

int main(int argc, char** argv) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    if (argc != 4 || std::string(argv[2]) != "--config") { return 1; }
    std::ifstream file(argv[3], std::ios::binary);
    const std::string mode(std::istreambuf_iterator<char>(file), {});
    const std::string command(argv[1]);
    if (command == "probe") {
        if (mode == "malformed") { std::cout << "{\"available\":true,\"available\":true}"; return 0; }
        if (mode == "unavailable") {
            std::cout << "{\"available\":false,\"label\":\"\",\"identity\":\"\"}";
        } else if (mode == "swapped") {
            std::cout << "{\"available\":true,\"label\":\"Different PIV key\",\"identity\":\"different.identity\"}";
        } else {
            std::cout << "{\"available\":true,\"label\":\"Test PIV key\",\"identity\":\"fixture.identity\"}";
        }
        return 0;
    }
    if (command != "unlock") { return 1; }
    const std::string request(std::istreambuf_iterator<char>(std::cin), {});
    if (request.find("\"pin\":\"test-pin\"") == std::string::npos ||
        request.find("\"identity\":\"fixture.identity\"") == std::string::npos || mode == "fail") { return 1; }
    if (mode == "hang") { std::this_thread::sleep_for(std::chrono::seconds(10)); }
    std::size_t count = 64;
    if (mode == "short") { count = 63; }
    if (mode == "long") { count = 65; }
    for (std::size_t index = 0; index < count; ++index) { std::cout.put(static_cast<char>(index)); }
    return std::cout.good() ? 0 : 1;
}

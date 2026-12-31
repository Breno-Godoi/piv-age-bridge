// SPDX-License-Identifier: MIT
#include "helper_process.hpp"

#include <cstdint>
#include <map>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace bridge {
namespace {

class ProbeParser {
public:
    explicit ProbeParser(std::string_view text) : text_(text) {}

    Probe parse() {
        Probe probe;
        bool found_available = false;
        bool found_label = false;
        bool found_identity = false;
        expect('{');
        bool first = true;
        while (!consume('}')) {
            if (!first) { expect(','); }
            first = false;
            const auto name = string();
            expect(':');
            if (name == "available") {
                if (found_available) { fail(); }
                found_available = true;
                probe.available = boolean();
            } else if (name == "label") {
                if (found_label) { fail(); }
                found_label = true;
                probe.label = string();
            } else if (name == "identity") {
                if (found_identity) { fail(); }
                found_identity = true;
                probe.identity = string();
            } else {
                // Fail closed if a different helper protocol is supplied.
                fail();
            }
        }
        whitespace();
        if (position_ != text_.size() || !found_available || !found_label ||
            !found_identity || probe.identity.size() > 1024 || probe.label.size() > 256) {
            fail();
        }
        if (probe.available && probe.identity.empty()) { fail(); }
        return probe;
    }

private:
    [[noreturn]] static void fail() { throw std::runtime_error("Invalid helper response"); }

    void whitespace() {
        while (position_ < text_.size()) {
            const char value = text_[position_];
            if (value != ' ' && value != '\t' && value != '\r' && value != '\n') { break; }
            ++position_;
        }
    }

    bool consume(char value) {
        whitespace();
        if (position_ == text_.size() || text_[position_] != value) { return false; }
        ++position_;
        return true;
    }

    void expect(char value) { if (!consume(value)) { fail(); } }

    bool boolean() {
        whitespace();
        if (text_.substr(position_, 4) == "true") { position_ += 4; return true; }
        if (text_.substr(position_, 5) == "false") { position_ += 5; return false; }
        fail();
    }

    unsigned hex4() {
        unsigned result = 0;
        for (unsigned index = 0; index < 4; ++index) {
            if (position_ == text_.size()) { fail(); }
            const char character = text_[position_++];
            unsigned value;
            if (character >= '0' && character <= '9') { value = character - '0'; }
            else if (character >= 'a' && character <= 'f') { value = character - 'a' + 10; }
            else if (character >= 'A' && character <= 'F') { value = character - 'A' + 10; }
            else { fail(); }
            result = result * 16 + value;
        }
        return result;
    }

    static void append_utf8(std::string& target, unsigned codepoint) {
        if (codepoint <= 0x7f) { target.push_back(static_cast<char>(codepoint)); }
        else if (codepoint <= 0x7ff) {
            target.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
            target.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        } else if (codepoint <= 0xffff) {
            target.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
            target.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
            target.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        } else {
            target.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
            target.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
            target.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
            target.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        }
    }

    std::string string() {
        expect('"');
        std::string result;
        while (position_ < text_.size()) {
            const unsigned char character = static_cast<unsigned char>(text_[position_++]);
            if (character == '"') { return result; }
            if (character < 0x20) { fail(); }
            if (character != '\\') { result.push_back(static_cast<char>(character)); continue; }
            if (position_ == text_.size()) { fail(); }
            switch (text_[position_++]) {
                case '"': result.push_back('"'); break;
                case '\\': result.push_back('\\'); break;
                case '/': result.push_back('/'); break;
                case 'b': result.push_back('\b'); break;
                case 'f': result.push_back('\f'); break;
                case 'n': result.push_back('\n'); break;
                case 'r': result.push_back('\r'); break;
                case 't': result.push_back('\t'); break;
                case 'u': {
                    unsigned point = hex4();
                    if (point >= 0xd800 && point <= 0xdbff) {
                        if (text_.substr(position_, 2) != "\\u") { fail(); }
                        position_ += 2;
                        const unsigned low = hex4();
                        if (low < 0xdc00 || low > 0xdfff) { fail(); }
                        point = 0x10000 + ((point - 0xd800) << 10) + low - 0xdc00;
                    } else if (point >= 0xdc00 && point <= 0xdfff) { fail(); }
                    if (point == 0) { fail(); }
                    append_utf8(result, point);
                    break;
                }
                default: fail();
            }
        }
        fail();
    }

    std::string_view text_;
    std::size_t position_ = 0;
};

void append_json_string(std::string& output, const unsigned char* bytes, std::size_t length) {
    static constexpr char digits[] = "0123456789abcdef";
    output.push_back('"');
    for (std::size_t index = 0; index < length; ++index) {
        const unsigned char value = bytes[index];
        if (value == '"' || value == '\\') {
            output.push_back('\\');
            output.push_back(static_cast<char>(value));
        } else if (value < 0x20) {
            output.append("\\u00");
            output.push_back(digits[value >> 4]);
            output.push_back(digits[value & 15]);
        } else { output.push_back(static_cast<char>(value)); }
    }
    output.push_back('"');
}

} // namespace

Probe parse_probe(const std::vector<unsigned char>& bytes) {
    return ProbeParser(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size())).parse();
}

std::string unlock_request(const unsigned char* pin, std::size_t length, const std::string& identity) {
    std::string request;
    // Reserve before adding the PIN, avoiding reallocation of a secret buffer.
    request.reserve(length * 6 + identity.size() * 6 + 40);
    request.append("{\"pin\":");
    append_json_string(request, pin, length);
    request.append(",\"identity\":");
    append_json_string(request, reinterpret_cast<const unsigned char*>(identity.data()), identity.size());
    request.append("}\n");
    return request;
}

} // namespace bridge

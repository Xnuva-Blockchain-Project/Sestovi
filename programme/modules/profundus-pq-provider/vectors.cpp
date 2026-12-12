// SPDX-License-Identifier: MIT
#include "provider.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <sstream>
#include <string>
#include <vector>

using namespace profundus::pq;
namespace {
std::vector<std::uint8_t> hex(const std::string& text, std::size_t bound) {
    if (text == "-") return {};
    if (text.size() % 2 || text.size() / 2 > bound)
        throw std::runtime_error("bad hex length");
    auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::runtime_error("bad hex digit");
    };
    std::vector<std::uint8_t> out;
    out.reserve(text.size()/2);
    for (std::size_t i = 0; i < text.size(); i += 2)
        out.push_back(static_cast<std::uint8_t>((nibble(text[i]) << 4) | nibble(text[i+1])));
    return out;
}
}
int main(int argc, char** argv) {
    if (argc != 2) { std::cerr << "usage: profundus_pq_vectors reviewed-vectors.txt\n"; return 2; }
    try {
        Provider provider;
        if (!provider.ready()) throw std::runtime_error("provider unavailable");
        std::ifstream in(argv[1]);
        if (!in) throw std::runtime_error("cannot open vector file");
        std::string line;
        unsigned positive = 0, negative = 0, row = 0;
        // Trusted reviewed fixture input only; not a network parser.
        while (std::getline(in, line)) {
            ++row;
            if (line.empty() || line.front() == '#') continue;
            std::istringstream fields(line);
            std::string expected, pk, message, sig, extra;
            if (!(fields >> expected >> pk >> message >> sig) || (fields >> extra) ||
                (expected != "valid" && expected != "invalid"))
                throw std::runtime_error("bad row " + std::to_string(row));
            const auto p = hex(pk, PUBLIC_KEY_BYTES);
            const auto m = hex(message, MAX_MESSAGE_BYTES);
            const auto s = hex(sig, SIGNATURE_BYTES);
            const auto result = provider.verify(p, m, s);
            // Never allow a provider failure or malformed row to count as an
            // independently expected cryptographic rejection.
            if (result != (expected == "valid" ? Result::valid : Result::invalid))
                throw std::runtime_error("vector mismatch at row " + std::to_string(row));
            if (expected == "valid") ++positive; else ++negative;
        }
        if (!in.eof() || !positive || !negative)
            throw std::runtime_error("incomplete vector evidence");
        std::cout << "positive=" << positive << " negative=" << negative << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

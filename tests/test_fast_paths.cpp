// The fast helpers agree with the plain way at every length and position.
#include <catch2/catch_test_macros.hpp>
#include <cctype>
#include <string>

#include "durin.hpp"

TEST_CASE("same_secret agrees with == at every length and differing position") {
    for (std::size_t n = 0; n <= 72; ++n) {
        std::string a(n, 'x');
        for (std::size_t i = 0; i < n; ++i) {
            a.at(i) = static_cast<char>('A' + ((i * 7) % 50));
        }
        CHECK(durin::same_secret(a, a));
        CHECK_FALSE(durin::same_secret(a, a + "y"));
        CHECK_FALSE(durin::same_secret(a + "y", a));
        for (std::size_t at = 0; at < n; ++at) {
            for (const unsigned flip : {1U, 0x80U}) {
                std::string b = a;
                b.at(at) = static_cast<char>(static_cast<unsigned char>(b.at(at)) ^ flip);
                CHECK_FALSE(durin::same_secret(a, b));
            }
        }
    }
}

TEST_CASE("lower changes only A to Z") {
    for (int c = 0; c < 256; ++c) {
        const std::string in(1, static_cast<char>(c));
        const char want = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c);
        CHECK(durin::lower(in) == std::string(1, want));
    }
    CHECK(durin::lower("Photos.LAB:8443") == "photos.lab:8443");
}

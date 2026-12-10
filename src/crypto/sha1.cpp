#include "crypto/sha1.h"

#include <cstring>

namespace Crypto {
namespace {

inline std::uint32_t Rotl(std::uint32_t value, int bits)
{
    return (value << bits) | (value >> (32 - bits));
}

void Block(std::uint32_t hash[5], const std::uint8_t* input)
{
    std::uint32_t words[80];
    for (int i = 0; i < 16; ++i)
    {
        words[i] = (static_cast<std::uint32_t>(input[i * 4]) << 24)
                 | (static_cast<std::uint32_t>(input[i * 4 + 1]) << 16)
                 | (static_cast<std::uint32_t>(input[i * 4 + 2]) << 8)
                 | static_cast<std::uint32_t>(input[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i)
        words[i] = Rotl(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1);

    std::uint32_t a = hash[0];
    std::uint32_t b = hash[1];
    std::uint32_t c = hash[2];
    std::uint32_t d = hash[3];
    std::uint32_t e = hash[4];
    for (int i = 0; i < 80; ++i)
    {
        std::uint32_t f = 0;
        std::uint32_t k = 0;
        if (i < 20)
        {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        }
        else if (i < 40)
        {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        }
        else if (i < 60)
        {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        }
        else
        {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        const std::uint32_t temp = Rotl(a, 5) + f + e + k + words[i];
        e = d;
        d = c;
        c = Rotl(b, 30);
        b = a;
        a = temp;
    }
    hash[0] += a;
    hash[1] += b;
    hash[2] += c;
    hash[3] += d;
    hash[4] += e;
}

}

void Sha1(const std::uint8_t* data, std::size_t size, std::uint8_t digest[20])
{
    std::uint32_t hash[5] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u,
    };

    const std::size_t blocks = size / 64;
    for (std::size_t i = 0; i < blocks; ++i)
        Block(hash, data + i * 64);

    std::uint8_t tail[128];
    std::size_t rest = size - blocks * 64;
    if (rest != 0)
        std::memcpy(tail, data + blocks * 64, rest);
    tail[rest++] = 0x80;
    const std::size_t padded = rest <= 56 ? 64 : 128;
    std::memset(tail + rest, 0, padded - rest);

    const std::uint64_t bits = static_cast<std::uint64_t>(size) * 8;
    for (int i = 0; i < 8; ++i)
        tail[padded - 1 - static_cast<std::size_t>(i)] =
            static_cast<std::uint8_t>(bits >> (i * 8));

    for (std::size_t i = 0; i < padded; i += 64)
        Block(hash, tail + i);

    for (int i = 0; i < 20; ++i)
        digest[i] = static_cast<std::uint8_t>(hash[i / 4] >> (24 - (i % 4) * 8));
}

}

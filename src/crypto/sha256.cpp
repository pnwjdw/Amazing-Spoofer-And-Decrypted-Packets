#include "crypto/sha256.h"

#include <cstring>

namespace Crypto {
namespace {

constexpr std::uint32_t kRoundConstants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

std::uint32_t RotateRight(std::uint32_t value, int bits)
{
    return (value >> bits) | (value << (32 - bits));
}

struct Context
{
    std::uint32_t state[8];
    std::uint8_t buffer[64];
    std::size_t buffered;
    std::uint64_t length;
};

void Compress(std::uint32_t state[8], const std::uint8_t block[64])
{
    std::uint32_t w[64];
    for (int i = 0; i < 16; ++i)
    {
        w[i] = std::uint32_t(block[i * 4]) << 24
             | std::uint32_t(block[i * 4 + 1]) << 16
             | std::uint32_t(block[i * 4 + 2]) << 8
             | std::uint32_t(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i)
    {
        const std::uint32_t s0 = RotateRight(w[i - 15], 7) ^ RotateRight(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const std::uint32_t s1 = RotateRight(w[i - 2], 17) ^ RotateRight(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i)
    {
        const std::uint32_t s1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
        const std::uint32_t ch = (e & f) ^ (~e & g);
        const std::uint32_t t1 = h + s1 + ch + kRoundConstants[i] + w[i];
        const std::uint32_t s0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
        const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void Init(Context& context)
{
    context.state[0] = 0x6a09e667; context.state[1] = 0xbb67ae85;
    context.state[2] = 0x3c6ef372; context.state[3] = 0xa54ff53a;
    context.state[4] = 0x510e527f; context.state[5] = 0x9b05688c;
    context.state[6] = 0x1f83d9ab; context.state[7] = 0x5be0cd19;
    context.buffered = 0;
    context.length = 0;
}

void Update(Context& context, const std::uint8_t* data, std::size_t size)
{
    context.length += size;
    while (size > 0)
    {
        const std::size_t take = size < 64 - context.buffered ? size : 64 - context.buffered;
        std::memcpy(context.buffer + context.buffered, data, take);
        context.buffered += take;
        data += take;
        size -= take;
        if (context.buffered == 64)
        {
            Compress(context.state, context.buffer);
            context.buffered = 0;
        }
    }
}

void Finalize(Context& context, std::uint8_t digest[32])
{
    const std::uint64_t bits = context.length * 8;

    context.buffer[context.buffered++] = 0x80;
    if (context.buffered > 56)
    {
        std::memset(context.buffer + context.buffered, 0, 64 - context.buffered);
        Compress(context.state, context.buffer);
        context.buffered = 0;
    }
    std::memset(context.buffer + context.buffered, 0, 56 - context.buffered);
    for (int i = 0; i < 8; ++i)
        context.buffer[56 + i] = static_cast<std::uint8_t>(bits >> (56 - i * 8));
    Compress(context.state, context.buffer);

    for (int i = 0; i < 8; ++i)
    {
        digest[i * 4] = static_cast<std::uint8_t>(context.state[i] >> 24);
        digest[i * 4 + 1] = static_cast<std::uint8_t>(context.state[i] >> 16);
        digest[i * 4 + 2] = static_cast<std::uint8_t>(context.state[i] >> 8);
        digest[i * 4 + 3] = static_cast<std::uint8_t>(context.state[i]);
    }
}

}

void Sha256(const std::uint8_t* data, std::size_t size, std::uint8_t digest[32])
{
    Context context;
    Init(context);
    Update(context, data, size);
    Finalize(context, digest);
}

void HmacSha256(const std::uint8_t* key, std::size_t keySize,
                const std::uint8_t* data, std::size_t size, std::uint8_t digest[32])
{
    std::uint8_t block[64] = {};
    if (keySize > 64)
        Sha256(key, keySize, block);
    else
        std::memcpy(block, key, keySize);

    std::uint8_t innerDigest[32];
    {
        Context context;
        Init(context);
        for (int i = 0; i < 64; ++i)
            block[i] ^= 0x36;
        Update(context, block, 64);
        Update(context, data, size);
        Finalize(context, innerDigest);
    }
    {
        Context context;
        Init(context);
        for (int i = 0; i < 64; ++i)
            block[i] ^= 0x5c ^ 0x36;
        Update(context, block, 64);
        Update(context, innerDigest, 32);
        Finalize(context, digest);
    }
}

}

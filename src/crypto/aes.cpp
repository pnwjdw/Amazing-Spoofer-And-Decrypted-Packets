#include "crypto/aes.h"

namespace Crypto {
namespace {

constexpr std::uint8_t kSbox[256] = {
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
};

constexpr std::uint8_t kInvSbox[256] = {
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
};

constexpr std::uint8_t kRcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
};

std::uint32_t SubWord(std::uint32_t word)
{
    return (std::uint32_t(kSbox[word & 0xFF])
          | std::uint32_t(kSbox[(word >> 8) & 0xFF]) << 8
          | std::uint32_t(kSbox[(word >> 16) & 0xFF]) << 16
          | std::uint32_t(kSbox[(word >> 24) & 0xFF]) << 24);
}

std::uint32_t RotWord(std::uint32_t word)
{
    return (word >> 8) | (word << 24);
}

std::uint32_t WordAt(const std::uint8_t* bytes)
{
    return std::uint32_t(bytes[0]) | std::uint32_t(bytes[1]) << 8
         | std::uint32_t(bytes[2]) << 16 | std::uint32_t(bytes[3]) << 24;
}

void StoreWord(std::uint8_t* bytes, std::uint32_t word)
{
    bytes[0] = std::uint8_t(word);
    bytes[1] = std::uint8_t(word >> 8);
    bytes[2] = std::uint8_t(word >> 16);
    bytes[3] = std::uint8_t(word >> 24);
}

void XorWords(std::uint8_t* state, const std::uint32_t* keys, int round)
{
    const std::uint32_t* roundKey = keys + round * 4;
    for (int column = 0; column < 4; ++column)
    {
        const std::uint32_t word = std::uint32_t(state[column * 4])
                                 | std::uint32_t(state[column * 4 + 1]) << 8
                                 | std::uint32_t(state[column * 4 + 2]) << 16
                                 | std::uint32_t(state[column * 4 + 3]) << 24;
        const std::uint32_t mixed = word ^ roundKey[column];
        state[column * 4] = std::uint8_t(mixed);
        state[column * 4 + 1] = std::uint8_t(mixed >> 8);
        state[column * 4 + 2] = std::uint8_t(mixed >> 16);
        state[column * 4 + 3] = std::uint8_t(mixed >> 24);
    }
}

void ShiftRows(std::uint8_t state[16])
{
    // Column major layout: row r rotates left by r columns.
    std::uint8_t rotated[16];
    for (int column = 0; column < 4; ++column)
    {
        for (int row = 0; row < 4; ++row)
            rotated[column * 4 + row] = state[((column + row) & 3) * 4 + row];
    }
    for (int i = 0; i < 16; ++i)
        state[i] = rotated[i];
}

void SubBytes(std::uint8_t state[16])
{
    for (int i = 0; i < 16; ++i)
        state[i] = kSbox[state[i]];
}

void MixColumns(std::uint8_t state[16])
{
    const auto dbl = [](std::uint8_t x) -> std::uint8_t
    {
        return static_cast<std::uint8_t>((x << 1) ^ ((x & 0x80) ? 0x1B : 0x00));
    };

    for (int column = 0; column < 4; ++column)
    {
        std::uint8_t* c = state + column * 4;
        const std::uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        const std::uint8_t t = static_cast<std::uint8_t>(a0 ^ a1 ^ a2 ^ a3);

        c[0] = static_cast<std::uint8_t>(a0 ^ t ^ dbl(static_cast<std::uint8_t>(a0 ^ a1)));
        c[1] = static_cast<std::uint8_t>(a1 ^ t ^ dbl(static_cast<std::uint8_t>(a1 ^ a2)));
        c[2] = static_cast<std::uint8_t>(a2 ^ t ^ dbl(static_cast<std::uint8_t>(a2 ^ a3)));
        c[3] = static_cast<std::uint8_t>(a3 ^ t ^ dbl(static_cast<std::uint8_t>(a3 ^ a0)));
    }
}

void InvShiftRows(std::uint8_t state[16])
{
    std::uint8_t swap = state[13];
    state[13] = state[9];
    state[9] = state[5];
    state[5] = state[1];
    state[1] = swap;

    swap = state[2];
    state[2] = state[10];
    state[10] = swap;
    swap = state[6];
    state[6] = state[14];
    state[14] = swap;

    swap = state[3];
    state[3] = state[7];
    state[7] = state[11];
    state[11] = state[15];
    state[15] = swap;
}

void InvSubBytes(std::uint8_t state[16])
{
    for (int i = 0; i < 16; ++i)
        state[i] = kInvSbox[state[i]];
}

void InvMixColumns(std::uint8_t state[16])
{
    const auto dbl = [](std::uint8_t x) -> std::uint8_t
    {
        return static_cast<std::uint8_t>((x << 1) ^ ((x & 0x80) ? 0x1B : 0x00));
    };
    // GF(2^8) multiples of the inverse MixColumns matrix: 9, 11, 13, 14.
    const auto mul9 = [dbl](std::uint8_t x) { return static_cast<std::uint8_t>(dbl(dbl(dbl(x))) ^ x); };
    const auto mul11 = [dbl](std::uint8_t x) { return static_cast<std::uint8_t>(dbl(dbl(dbl(x))) ^ dbl(x) ^ x); };
    const auto mul13 = [dbl](std::uint8_t x) { return static_cast<std::uint8_t>(dbl(dbl(dbl(x))) ^ dbl(dbl(x)) ^ x); };
    const auto mul14 = [dbl](std::uint8_t x) { return static_cast<std::uint8_t>(dbl(dbl(dbl(x))) ^ dbl(dbl(x)) ^ dbl(x)); };

    for (int column = 0; column < 4; ++column)
    {
        std::uint8_t* c = state + column * 4;
        const std::uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];

        c[0] = mul14(a0) ^ mul11(a1) ^ mul13(a2) ^ mul9(a3);
        c[1] = mul9(a0) ^ mul14(a1) ^ mul11(a2) ^ mul13(a3);
        c[2] = mul13(a0) ^ mul9(a1) ^ mul14(a2) ^ mul11(a3);
        c[3] = mul11(a0) ^ mul13(a1) ^ mul9(a2) ^ mul14(a3);
    }
}

}

Aes::Aes(const std::uint8_t* key, std::size_t keySize)
    : roundKeys_{}, rounds_(0)
{
    const int nk = keySize == 32 ? 8 : (keySize == 16 ? 4 : 0);
    if (nk == 0)
        return;

    rounds_ = nk + 6;
    const int total = 4 * (rounds_ + 1);

    for (int i = 0; i < nk; ++i)
        roundKeys_[i] = WordAt(key + i * 4);

    for (int i = nk; i < total; ++i)
    {
        std::uint32_t temp = roundKeys_[i - 1];
        if (i % nk == 0)
            temp = SubWord(RotWord(temp)) ^ std::uint32_t(kRcon[i / nk]);
        else if (nk == 8 && i % nk == 4)
            temp = SubWord(temp);
        roundKeys_[i] = roundKeys_[i - nk] ^ temp;
    }
}

void Aes::DecryptBlock(const std::uint8_t input[kBlock], std::uint8_t output[kBlock]) const
{
    if (rounds_ == 0)
        return;

    std::uint8_t state[kBlock];
    for (int i = 0; i < kBlock; ++i)
        state[i] = input[i];

    XorWords(state, roundKeys_, rounds_);
    for (int round = rounds_ - 1; round > 0; --round)
    {
        InvShiftRows(state);
        InvSubBytes(state);
        XorWords(state, roundKeys_, round);
        InvMixColumns(state);
    }
    InvShiftRows(state);
    InvSubBytes(state);
    XorWords(state, roundKeys_, 0);

    for (int i = 0; i < kBlock; ++i)
        output[i] = state[i];
}

void Aes::EncryptBlock(const std::uint8_t input[kBlock], std::uint8_t output[kBlock]) const
{
    if (rounds_ == 0)
        return;

    std::uint8_t state[kBlock];
    for (int i = 0; i < kBlock; ++i)
        state[i] = input[i];

    XorWords(state, roundKeys_, 0);
    for (int round = 1; round < rounds_; ++round)
    {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        XorWords(state, roundKeys_, round);
    }
    SubBytes(state);
    ShiftRows(state);
    XorWords(state, roundKeys_, rounds_);

    for (int i = 0; i < kBlock; ++i)
        output[i] = state[i];
}

void DecryptCbc(const Aes& aes, const std::uint8_t iv[16],
                const std::uint8_t* input, std::size_t size, std::uint8_t* output)
{
    if (size == 0 || size % Aes::kBlock != 0)
        return;

    std::uint8_t previous[16];
    for (int i = 0; i < 16; ++i)
        previous[i] = iv[i];

    for (std::size_t offset = 0; offset < size; offset += Aes::kBlock)
    {
        const std::uint8_t* cipher = input + offset;
        aes.DecryptBlock(cipher, output + offset);
        for (int i = 0; i < 16; ++i)
        {
            output[offset + i] ^= previous[i];
            previous[i] = cipher[i];
        }
    }
}

void EncryptCbc(const Aes& aes, const std::uint8_t iv[16],
                const std::uint8_t* input, std::size_t size, std::uint8_t* output)
{
    if (size == 0 || size % Aes::kBlock != 0)
        return;

    std::uint8_t previous[16];
    for (int i = 0; i < 16; ++i)
        previous[i] = iv[i];

    for (std::size_t offset = 0; offset < size; offset += Aes::kBlock)
    {
        std::uint8_t block[16];
        for (int i = 0; i < 16; ++i)
            block[i] = static_cast<std::uint8_t>(input[offset + i] ^ previous[i]);
        aes.EncryptBlock(block, output + offset);
        for (int i = 0; i < 16; ++i)
            previous[i] = output[offset + i];
    }
}

std::size_t PaddedSize(std::size_t size)
{
    return (size / Aes::kBlock + 1) * Aes::kBlock;
}

std::size_t PadPkcs7(std::uint8_t* data, std::size_t size, std::size_t capacity)
{
    const std::size_t pad = Aes::kBlock - size % Aes::kBlock;
    if (size + pad > capacity)
        return 0;
    for (std::size_t i = 0; i < pad; ++i)
        data[size + i] = static_cast<std::uint8_t>(pad);
    return size + pad;
}

bool UnpadPkcs7(const std::uint8_t* data, std::size_t size, std::size_t& unpaddedSize)
{
    if (size == 0 || size % 16 != 0)
        return false;

    const std::uint8_t pad = data[size - 1];
    if (pad == 0 || pad > 16)
        return false;
    for (std::size_t i = size - pad; i < size; ++i)
    {
        if (data[i] != pad)
            return false;
    }
    unpaddedSize = size - pad;
    return true;
}

}

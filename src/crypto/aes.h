#pragma once

#include <cstddef>
#include <cstdint>

namespace Crypto {

class Aes
{
public:
    static constexpr std::size_t kBlock = 16;

    Aes(const std::uint8_t* key, std::size_t keySize);

    void DecryptBlock(const std::uint8_t input[kBlock], std::uint8_t output[kBlock]) const;
    void EncryptBlock(const std::uint8_t input[kBlock], std::uint8_t output[kBlock]) const;

private:
    std::uint32_t roundKeys_[60];
    int rounds_;
};

void DecryptCbc(const Aes& aes, const std::uint8_t iv[16],
                const std::uint8_t* input, std::size_t size, std::uint8_t* output);

void EncryptCbc(const Aes& aes, const std::uint8_t iv[16],
                const std::uint8_t* input, std::size_t size, std::uint8_t* output);

std::size_t PaddedSize(std::size_t size);

std::size_t PadPkcs7(std::uint8_t* data, std::size_t size, std::size_t capacity);

bool UnpadPkcs7(const std::uint8_t* data, std::size_t size, std::size_t& unpaddedSize);

}

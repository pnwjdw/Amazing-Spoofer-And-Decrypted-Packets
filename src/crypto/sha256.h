#pragma once

#include <cstddef>
#include <cstdint>

namespace Crypto {

void Sha256(const std::uint8_t* data, std::size_t size, std::uint8_t digest[32]);

void HmacSha256(const std::uint8_t* key, std::size_t keySize,
                const std::uint8_t* data, std::size_t size, std::uint8_t digest[32]);

}

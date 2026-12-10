#pragma once

#include <cstddef>
#include <cstdint>

namespace Crypto {

void Sha1(const std::uint8_t* data, std::size_t size, std::uint8_t digest[20]);

}

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace Net::MsgPack {

bool Format(const std::uint8_t* data, std::size_t size, std::string& out);

}

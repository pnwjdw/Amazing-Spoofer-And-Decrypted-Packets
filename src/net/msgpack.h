#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace Net::MsgPack {

// Best effort msgpack to readable text. Returns true when exactly one
// complete value was consumed. Output is capped, so huge payloads render
// with an ellipsis instead of flooding the console.
bool Format(const std::uint8_t* data, std::size_t size, std::string& out);

}

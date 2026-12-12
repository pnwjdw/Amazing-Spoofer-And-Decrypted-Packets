#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Net::Spoof {

bool Init(const std::string& dllDirectory);
bool Enabled();

std::string Path();
bool Reload();
unsigned Replacements();
unsigned Regenerations();

bool Rewrite(std::vector<std::uint8_t>& payload);

bool RewriteDf19Token(std::vector<std::uint8_t>& token);

void RandomBytes(std::uint8_t* out, std::size_t size);

std::string DerivedHwid(const std::string& uuid, const std::string& cpuid,
                        const std::string& pnpDevice);

}

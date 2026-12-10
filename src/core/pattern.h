#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace Core::Pattern {

struct Region
{
    std::uintptr_t base = 0;
    std::size_t size = 0;
};

// Resolves a PE section of a loaded module by name.
bool FindSection(const char* moduleName, const char* sectionName, Region& out);

// Byte pattern with space separated hex pairs, '??' / '?' wildcards.
std::size_t Count(Region region, const char* pattern);
std::uintptr_t Find(Region region, const char* pattern);

// Every match address, in order.
std::vector<std::uintptr_t> FindAll(Region region, const char* pattern);

// SEH guarded read, safe for arbitrary addresses.
bool ReadBytes(std::uintptr_t address, void* buffer, std::size_t size);

}

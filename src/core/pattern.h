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

bool FindSection(const char* moduleName, const char* sectionName, Region& out);

std::size_t Count(Region region, const char* pattern);
std::uintptr_t Find(Region region, const char* pattern);

std::vector<std::uintptr_t> FindAll(Region region, const char* pattern);

bool ReadBytes(std::uintptr_t address, void* buffer, std::size_t size);

}

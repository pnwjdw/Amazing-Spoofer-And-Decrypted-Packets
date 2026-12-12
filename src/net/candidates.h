#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace Net::Candidates {

struct Object
{
    std::uintptr_t object;
    std::uintptr_t guard;
};

using Reader = bool (*)(std::uintptr_t address, void* buffer, std::size_t size);

struct Report
{
    std::size_t stubHits = 0;
    std::size_t shaped = 0;
    const char* source = "none";
};

bool Shaped(std::uintptr_t object, Reader read);

std::size_t Collect(std::uintptr_t imageBase, std::uintptr_t textBase, std::size_t textSize,
                    std::uintptr_t dataBase, std::size_t dataSize,
                    Reader read, std::vector<Object>& out, Report& report);

}

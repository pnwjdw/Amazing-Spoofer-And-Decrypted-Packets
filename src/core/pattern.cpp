#include "core/pattern.h"

#include <windows.h>

#include <cstring>

namespace Core::Pattern {
namespace {

struct Nibble
{
    int value;
    bool set;
};

// Consumes exactly one pattern character: a hex digit or a '?' wildcard.
// A byte is always formed by two consecutive calls in MatchAt.
Nibble NibbleAt(const char* pattern, std::size_t& cursor)
{
    while (pattern[cursor] == ' ')
        ++cursor;

    const char c = pattern[cursor];
    if (c == '\0')
        return {0, false};
    ++cursor;
    if (c == '?')
        return {0, false};

    auto value = [](char ch) -> int
    {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        return -1;
    };

    const int digit = value(c);
    return {digit < 0 ? 0 : digit, digit >= 0};
}

bool MatchAt(const std::uint8_t* data, std::size_t size, std::size_t offset,
             const char* pattern)
{
    std::size_t cursor = 0;
    for (;;)
    {
        const Nibble pair[2] = {NibbleAt(pattern, cursor), NibbleAt(pattern, cursor)};
        if (!pair[0].set && !pair[1].set && pattern[cursor] == '\0')
            return true;
        if (offset >= size)
            return false;

        if (pair[0].set || pair[1].set)
        {
            const std::uint8_t byte = static_cast<std::uint8_t>((pair[0].value << 4) | pair[1].value);
            if (data[offset] != byte)
                return false;
        }
        ++offset;
    }
}

}

bool FindSection(const char* moduleName, const char* sectionName, Region& out)
{
    const HMODULE module = GetModuleHandleA(moduleName);
    if (module == nullptr)
        return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return false;

    const auto* headers = reinterpret_cast<const IMAGE_NT_HEADERS*>(
        reinterpret_cast<const std::uint8_t*>(module) + dos->e_lfanew);
    if (headers->Signature != IMAGE_NT_SIGNATURE)
        return false;

    auto* section = IMAGE_FIRST_SECTION(headers);
    for (std::size_t i = 0; i < headers->FileHeader.NumberOfSections; ++i, ++section)
    {
        if (std::strncmp(reinterpret_cast<const char*>(section->Name), sectionName,
                         sizeof(section->Name)) != 0)
            continue;

        out.base = reinterpret_cast<std::uintptr_t>(module)
                 + section->VirtualAddress;
        out.size = section->Misc.VirtualSize;
        return out.size > 0;
    }
    return false;
}

std::size_t Count(Region region, const char* pattern)
{
    if (region.base == 0 || region.size == 0)
        return 0;

    const auto* data = reinterpret_cast<const std::uint8_t*>(region.base);
    std::size_t matches = 0;
    for (std::size_t offset = 0; offset < region.size; ++offset)
    {
        if (MatchAt(data, region.size, offset, pattern))
        {
            ++matches;
            // Patterns of this shape cannot overlap themselves; skipping the
            // matched body keeps dense prologues from double counting.
            offset += 8;
        }
    }
    return matches;
}

std::uintptr_t Find(Region region, const char* pattern)
{
    if (region.base == 0 || region.size == 0)
        return 0;

    const auto* data = reinterpret_cast<const std::uint8_t*>(region.base);
    for (std::size_t offset = 0; offset < region.size; ++offset)
    {
        if (MatchAt(data, region.size, offset, pattern))
            return region.base + offset;
    }
    return 0;
}

std::vector<std::uintptr_t> FindAll(Region region, const char* pattern)
{
    std::vector<std::uintptr_t> out;
    if (region.base == 0 || region.size == 0)
        return out;

    const auto* data = reinterpret_cast<const std::uint8_t*>(region.base);
    for (std::size_t offset = 0; offset < region.size; ++offset)
    {
        if (MatchAt(data, region.size, offset, pattern))
            out.push_back(region.base + offset);
    }
    return out;
}

bool ReadBytes(std::uintptr_t address, void* buffer, std::size_t size)
{
    __try
    {
        const void* source = reinterpret_cast<const void*>(address);
        void* destination = buffer;
        // Length 0 reads are meaningless but harmless; keep the guard uniform.
        volatile std::uint8_t probe = *static_cast<const volatile std::uint8_t*>(source);
        (void)probe;
        std::memcpy(destination, source, size);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

}

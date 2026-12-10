#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace Net::Candidates {

// One possible packet_encryption object. `guard` is the magic static init
// marker when the code stub revealed it, otherwise zero. The guard is not a
// pointer: it holds -1 while the constructor runs.
struct Object
{
    std::uintptr_t object;
    std::uintptr_t guard;
};

// Same contract as Core::Pattern::ReadBytes: copy `size` bytes from an
// absolute address, return false on any fault. Kept as a plain function
// pointer so the locator can run against a dumped image without the process.
using Reader = bool (*)(std::uintptr_t address, void* buffer, std::size_t size);

// How the objects were found, for the console line.
struct Report
{
    std::size_t stubHits = 0;
    std::size_t shaped = 0;
    const char* source = "none";
};

// True when the object carries the class fingerprint that the constructor
// writes: 1.0f in front, the two sigslot size constants at +0x18 / +0x1C.
bool Shaped(std::uintptr_t object, Reader read);

// Collects candidate objects from three independent anchors, cheapest first:
//   stub   every "cmp [guard], -1" magic static stub, object operand taken
//          from the nearby "mov ecx, imm32" / "push imm32";
//   direct every data pointer loaded into ecx/eax in the whole .text whose
//          target looks class shaped;
//   shape  the class fingerprint scanned in .data, which needs no code at all.
// A rebuild may move or rewrite any of them; whichever survives still yields
// the object, and the caller proves it cryptographically before use.
std::size_t Collect(std::uintptr_t imageBase, std::uintptr_t textBase, std::size_t textSize,
                    std::uintptr_t dataBase, std::size_t dataSize,
                    Reader read, std::vector<Object>& out, Report& report);

}

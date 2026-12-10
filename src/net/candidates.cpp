#include "net/candidates.h"

#include <cstring>

namespace Net::Candidates {
namespace {

// "cmp dword ptr [guard], -1" followed by the conditional push. The guard
// operand is the absolute address right after the opcode.
constexpr std::uint8_t kStub[] = {0x83, 0x3D, 0, 0, 0, 0, 0xFF, 0x75, 0};
constexpr std::uint8_t kStubMask[] = {1, 1, 0, 0, 0, 0, 1, 1, 0};
constexpr std::size_t kStubSize = sizeof(kStub);

// Instructions that load a fixed address are no longer required: the locator
// accepts every dword of the image and filters by class shape.

bool Hit(const std::uint8_t* at, const std::uint8_t* pattern, const std::uint8_t* mask,
         std::size_t size)
{
    for (std::size_t i = 0; i < size; ++i)
    {
        if (mask[i] != 0 && at[i] != pattern[i])
            return false;
    }
    return true;
}

std::uint32_t ReadLe32(const std::uint8_t* at)
{
    return std::uint32_t(at[0]) | std::uint32_t(at[1]) << 8
         | std::uint32_t(at[2]) << 16 | std::uint32_t(at[3]) << 24;
}

// An object always lives in the writable data section and is large enough for
// the key field and its two trailing bytes. Anything else is dropped before a
// single read is attempted.
bool Acceptable(std::uintptr_t object, std::uintptr_t dataBase, std::size_t dataSize)
{
    constexpr std::size_t kNeed = 0x200;
    const std::uint64_t end = std::uint64_t(object) + kNeed;
    return object >= dataBase && end <= std::uint64_t(dataBase) + dataSize;
}

bool Known(const std::vector<Object>& objects, std::uintptr_t object)
{
    for (const Object& entry : objects)
    {
        if (entry.object == object)
            return true;
    }
    return false;
}

void Add(std::vector<Object>& objects, std::uintptr_t object, std::uintptr_t guard)
{
    constexpr std::size_t kMaxObjects = 4096;
    if (Known(objects, object) || objects.size() >= kMaxObjects)
        return;
    objects.push_back({object, guard});
}

} // namespace

bool Shaped(std::uintptr_t object, Reader read)
{
    std::uint32_t lead = 0;
    std::uint32_t span = 0;
    std::uint32_t count = 0;
    return read(object, &lead, sizeof(lead))
        && read(object + 0x18, &span, sizeof(span))
        && read(object + 0x1C, &count, sizeof(count))
        && lead == 0x3F800000u && span == 7 && count == 8;
}

std::size_t Collect(std::uintptr_t imageBase, std::uintptr_t textBase, std::size_t textSize,
                    std::uintptr_t dataBase, std::size_t dataSize,
                    Reader read, std::vector<Object>& out, Report& report)
{
    (void)imageBase;
    if (read == nullptr || textBase == 0 || textSize < kStubSize || dataBase == 0 || dataSize < 0x200)
        return 0;

    std::vector<std::uint8_t> text(textSize);
    if (!read(textBase, text.data(), text.size()))
        return 0;

    bool shapedFound = false;

    // Pass 1: the lazy init stub itself. The object operand sits within a few
    // instructions after the guard compare; 64 bytes covers the push/call of
    // the guard and the register setup of any normal optimisation level.
    for (std::size_t at = 0; at + kStubSize < textSize; ++at)
    {
        if (!Hit(text.data() + at, kStub, kStubMask, kStubSize))
            continue;
        ++report.stubHits;

        std::uintptr_t guard = 0;
        read(textBase + at + 2, &guard, sizeof(std::uint32_t));

        const std::size_t limit = (at + 9 + 64 < textSize) ? at + 9 + 64 : textSize;
        std::uintptr_t fallback = 0;
        bool got = false;
        for (std::size_t probe = at + 9; probe + 4 <= limit; ++probe)
        {
            const std::uintptr_t object = ReadLe32(text.data() + probe);
            if (!Acceptable(object, dataBase, dataSize))
                continue;
            // A misaligned reading may hit the data range by chance, so a
            // class shaped target wins over the first acceptable one.
            if (Shaped(object, read))
            {
                Add(out, object, guard);
                shapedFound = true;
                got = true;
                break;
            }
            if (fallback == 0)
                fallback = object;
        }
        if (!got && fallback != 0)
            Add(out, fallback, guard);
    }

    // Pass 2: every 32 bit immediate / stored pointer in .text, accepted only
    // when the target is class shaped. No opcode is required, so a getter that
    // reaches the object through an unusual instruction still counts.
    for (std::size_t at = 0; at + 5 <= textSize; ++at)
    {
        const std::uintptr_t object = ReadLe32(text.data() + at);
        if (!Acceptable(object, dataBase, dataSize) || Known(out, object))
            continue;
        if (Shaped(object, read))
        {
            Add(out, object, 0);
            shapedFound = true;
        }
    }

    // Pass 3: the class fingerprint in .data alone. Nothing in the code is
    // needed, so this survives a full rewrite of the getter and constructor.
    // Only used when the code passes found nothing shaped, to keep the noise
    // down on healthy images.
    if (!shapedFound)
    {
        std::vector<std::uint8_t> data(dataSize);
        if (read(dataBase, data.data(), data.size()))
        {
            for (std::size_t at = 0; at + 0x20 <= data.size(); at += 4)
            {
                if (ReadLe32(data.data() + at) != 0x3F800000u)
                    continue;
                const std::uintptr_t object = dataBase + at;
                if (!Acceptable(object, dataBase, dataSize) || Known(out, object))
                    continue;
                if (!Shaped(object, read))
                    continue;
                Add(out, object, 0);
                at += 0x1C;
            }
        }
    }

    for (const Object& entry : out)
    {
        if (Shaped(entry.object, read))
            ++report.shaped;
    }

    if (!out.empty())
    {
        if (report.shaped != 0 && report.stubHits != 0)
            report.source = "stub and class shape";
        else if (report.shaped != 0)
            report.source = "class shape";
        else if (report.stubHits != 0)
            report.source = "init stub";
        else
            report.source = "data pointer";
    }
    return out.size();
}

} // namespace Net::Candidates

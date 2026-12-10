#include "spoof/spoof.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "core/console.h"
#include "crypto/sha1.h"

namespace Net::Spoof {
namespace {

// Bumped whenever the meaning of a stored value changes, so an old file is
// rejected and regenerated instead of being loaded with stale semantics.
constexpr unsigned kSchema = 5;

enum class Kind
{
    Guid,      // DD216FBB-9F6F-C1EC-7571-30C599B62855
    CpuId,     // BFEBFBFF00090675
    Pci,       // PCI\VEN_10DE&DEV_2489&...\4&2E6F6D9A&0&00083
    Hid,       // HID\VID_04D9&PID_D008&MI_01&COL01\7&38F6AD5A&0&0000
    Display,   // DISPLAY\XMI27B7\5&31f48e9c&0&UID4352_0
    Serial,    // 90DE809580A3
    Hash,      // 64/40/32 hex, casing follows the real value
    Recording, // {0.0.1.00000000}.{210f319f-6016-4e77-b7d3-c53cf95d9de5}
    CpuName,   // 12th Gen Intel(R) Core(TM) i5-12400F
    GpuName,   // NVIDIA GeForce RTX 3060 Ti
    OsName,    // Windows 11
    Short,     // the two filler fields of type 0x0D
};

struct Layout
{
    unsigned count;
    unsigned flags;
    Kind kind[5];
    const char* label[5];
    bool upper[5]; // casing of the live hash at this position, for the initial file
};

const Layout* LayoutOf(unsigned type)
{
    static const Layout kLayouts[] = {
        {4, 0, {Kind::Guid, Kind::CpuId, Kind::Pci, Kind::Hid},
         {"GUID", "CPU ID", "PCI ID", "HID instance"},
         {true, false, false, false}},
        {5, 0, {Kind::Display, Kind::Serial, Kind::Hash, Kind::Hash, Kind::Recording},
         {"monitor instance", "permanent address", "launcher hash", "hardware hash",
          "recording device"},
         {false, false, true, false, false}},
        {4, 0, {Kind::CpuName, Kind::GpuName, Kind::OsName, Kind::Hash},
         {"CPU model", "GPU model", "operating system", "system hash"},
         {false, false, false, false}},
        {2, 0, {Kind::Short, Kind::Short}, {"field 1", "field 2"},
         {false, false}},
        {2, 1, {Kind::Hash, Kind::Hash}, {"service device", "hardware hash"},
         {true, false}},
    };
    static const unsigned kTypes[] = {0x00, 0x04, 0x09, 0x0D, 0x0F};
    for (std::size_t i = 0; i < sizeof(kTypes) / sizeof(kTypes[0]); ++i)
    {
        if (kTypes[i] == type)
            return &kLayouts[i];
    }
    return nullptr;
}

// Lengths of the reference machine, used to build the file before the first
// packet arrives. A real packet with other lengths regenerates them.
struct Defaults
{
    unsigned type;
    std::size_t count;
    std::size_t length[5];
};

const Defaults kDefaults[] = {
    {0x00, 4, {36, 16, 62, 51, 0}},
    {0x04, 5, {38, 12, 64, 40, 55}},
    {0x09, 4, {36, 26, 10, 32, 0}},
    {0x0D, 2, {5, 5, 0, 0, 0}},
    {0x0F, 2, {64, 40, 0, 0, 0}},
};

struct Spec
{
    std::vector<std::size_t> lengths;
    std::vector<std::string> values;
    bool confirmed = false; // the values were checked against a live packet
};

struct Seen
{
    std::vector<std::string> value;

    bool Has(const std::string& candidate) const
    {
        for (const std::string& known : value)
        {
            if (known == candidate)
                return true;
        }
        return false;
    }

    void Add(const std::string& candidate)
    {
        value.push_back(candidate);
    }
};

std::mutex g_lock;
bool g_initialized = false;
std::string g_directory;
std::string g_path;
std::map<unsigned, Spec> g_specs;
unsigned g_replacements = 0;
unsigned g_regenerations = 0;
std::uint64_t g_random = 0;

// The hardware id in 0x04 is not free: the client sends
// SHA1(uuid + processorId + pnpDevice) over the three 0x00 values and the
// server recomputes it, banning the session when the hash does not match.
constexpr unsigned kHwidSource = 0x00;
constexpr unsigned kHwidPacket = 0x04;
constexpr std::size_t kHwidIndex = 3;

bool IsDerivedField(unsigned type, std::size_t index)
{
    return type == kHwidPacket && index == kHwidIndex;
}

std::string DigestText(const std::string& seed)
{
    std::uint8_t digest[20];
    Crypto::Sha1(reinterpret_cast<const std::uint8_t*>(seed.data()), seed.size(), digest);
    static const char kLower[] = "0123456789abcdef";
    std::string out;
    out.reserve(40);
    for (int i = 0; i < 20; ++i)
    {
        out += kLower[digest[i] >> 4];
        out += kLower[digest[i] & 0x0F];
    }
    return out;
}

// Rebuild the hardware id from the current 0x00 triple. Empty while 0x00 has
// no usable values yet. The client writes the digest in lower case regardless
// of the casing of the values it hashes, so the case is fixed here too.
std::string HwidFromStoreLocked()
{
    const auto source = g_specs.find(kHwidSource);
    if (source == g_specs.end() || source->second.values.size() < 3)
        return std::string();
    return DigestText(source->second.values[0] + source->second.values[1]
                      + source->second.values[2]);
}

// Keep the stored 0x04 hash in step whenever the 0x00 triple changes.
void RefreshHwidLocked()
{
    const auto target = g_specs.find(kHwidPacket);
    if (target == g_specs.end() || target->second.values.size() <= kHwidIndex)
        return;
    const std::string hwid = HwidFromStoreLocked();
    if (hwid.size() == target->second.values[kHwidIndex].size())
        target->second.values[kHwidIndex] = hwid;
}

// ---------------------------------------------------------------------------
// Random numbers
// ---------------------------------------------------------------------------

std::uint64_t SplitMix(std::uint64_t& state)
{
    state += 0x9E3779B97F4A7C15ull;
    std::uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

void Seed()
{
    LARGE_INTEGER counter{};
    QueryPerformanceCounter(&counter);
    const std::uint64_t stack = reinterpret_cast<std::uint64_t>(&counter);
    g_random = static_cast<std::uint64_t>(counter.QuadPart)
             ^ (static_cast<std::uint64_t>(GetTickCount64()) << 17)
             ^ (static_cast<std::uint64_t>(GetCurrentProcessId()) << 33)
             ^ stack;
    if (g_random == 0)
        g_random = 0x5BC10000ull;
    for (int i = 0; i < 4; ++i)
        SplitMix(g_random);
}

std::uint32_t Below(std::uint32_t bound)
{
    return bound == 0 ? 0 : static_cast<std::uint32_t>(SplitMix(g_random) % bound);
}

char HexChar(bool upper)
{
    const std::uint32_t value = Below(16);
    if (value < 10)
        return static_cast<char>('0' + value);
    return static_cast<char>((upper ? 'A' : 'a') + (value - 10));
}

char RandomLetter()
{
    return static_cast<char>('A' + Below(26));
}

bool IsHex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool IsDigit(char c)
{
    return c >= '0' && c <= '9';
}

bool IsLetter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsPrintable(const std::string& text)
{
    for (const char c : text)
    {
        if (c < 0x20 || c > 0x7E)
            return false;
    }
    return true;
}

std::size_t CountChar(const std::string& text, char needle)
{
    std::size_t count = 0;
    for (const char c : text)
        count += c == needle ? 1 : 0;
    return count;
}

// ---------------------------------------------------------------------------
// Shape checks
// ---------------------------------------------------------------------------

bool IsUuid(const std::string& text)
{
    if (text.size() != 36)
        return false;
    static const std::size_t dashes[] = {8, 13, 18, 23};
    for (std::size_t i = 0; i < text.size(); ++i)
    {
        bool dash = false;
        for (const std::size_t at : dashes)
            dash = dash || at == i;
        if (dash ? text[i] != '-' : !IsHex(text[i]))
            return false;
    }
    return true;
}

bool Fits(Kind kind, const std::string& value, std::size_t length)
{
    if (value.size() != length || !IsPrintable(value))
        return false;

    switch (kind)
    {
    case Kind::Guid:
        return IsUuid(value);

    case Kind::CpuId:
        for (const char c : value)
        {
            if (!IsHex(c))
                return false;
        }
        return true;

    case Kind::Pci:
        return value.compare(0, 8, "PCI\\VEN_") == 0
            && value.find("&DEV_") != std::string::npos
            && value.find("&SUBSYS_") != std::string::npos
            && value.find("&REV_") != std::string::npos
            && CountChar(value, '\\') == 2
            && value.back() != '\\';

    case Kind::Hid:
        return (value.compare(0, 4, "HID\\") == 0 || value.compare(0, 4, "USB\\") == 0)
            && value.find("VID_") != std::string::npos
            && value.find("PID_") != std::string::npos
            && CountChar(value, '\\') == 2
            && value.back() != '\\';

    case Kind::Display:
        return value.compare(0, 8, "DISPLAY\\") == 0
            && CountChar(value, '\\') == 2
            && value.back() != '\\';

    case Kind::Serial:
        for (const char c : value)
        {
            if (!IsHex(c))
                return false;
        }
        return true;

    case Kind::Hash:
        for (const char c : value)
        {
            if (!IsHex(c))
                return false;
        }
        return true;

    case Kind::Recording:
    {
        static const char kPrefix[] = "{0.0.1.00000000}.{";
        const std::size_t prefix = sizeof(kPrefix) - 1;
        return value.size() > prefix + 1 && value.compare(0, prefix, kPrefix) == 0
            && value.back() == '}'
            && IsUuid(value.substr(prefix, value.size() - prefix - 1));
    }

    case Kind::CpuName:
    case Kind::GpuName:
    case Kind::OsName:
    {
        bool letter = false;
        for (const char c : value)
            letter = letter || IsLetter(c);
        return letter;
    }

    case Kind::Short:
        for (const char c : value)
        {
            if (!IsLetter(c) && !IsDigit(c))
                return false;
        }
        return true;
    }
    return false;
}

// The two filler fields of 0x0D carry no personal data worth inventing: the
// live value (usually "empty") is mirrored as is.
bool Mirrors(Kind kind)
{
    return kind == Kind::Short;
}

// A hash has to keep the letter case of the real value, otherwise the pair
// looks synthetic. Values without letters (digits only) accept anything.
bool SameCase(const std::string& original, const std::string& value)
{
    bool upper = false;
    bool lower = false;
    for (const char c : original)
    {
        upper = upper || (c >= 'A' && c <= 'F');
        lower = lower || (c >= 'a' && c <= 'f');
    }
    if (upper == lower)
        return true;
    for (const char c : value)
    {
        if (upper && c >= 'a' && c <= 'f')
            return false;
        if (lower && c >= 'A' && c <= 'F')
            return false;
    }
    return true;
}

bool Matches(Kind kind, const std::string& original, const std::string& value)
{
    if (kind == Kind::Hash)
        return SameCase(original, value);

    if (kind == Kind::CpuId)
    {
        // The first 8 hex digits identify the vendor (BFEBFBFF is Intel,
        // 178BFBFF AMD). A zero half or another vendor would contradict the
        // CPU model sent in packet 0x09, so the loaded value has to keep it.
        if (original.size() < 8 || value.size() < 8)
            return true;
        for (std::size_t i = 0; i < 8; ++i)
        {
            char a = original[i];
            char b = value[i];
            if (a >= 'a' && a <= 'f')
                a = static_cast<char>(a - 0x20);
            if (b >= 'a' && b <= 'f')
                b = static_cast<char>(b - 0x20);
            if (a != b)
                return false;
        }
        return true;
    }

    return true;
}

// Human readable reason for a failed Matches(), used in the rejection logs.
const char* MismatchReason(Kind kind)
{
    if (kind == Kind::Hash)
        return "letter case changed";
    if (kind == Kind::CpuId)
        return "vendor half changed";
    return "value shape changed";
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

char HexLike(char templateChar)
{
    if (templateChar >= 'a' && templateChar <= 'f')
        return HexChar(false);
    if (templateChar >= 'A' && templateChar <= 'F')
        return HexChar(true);
    return HexChar(Below(2) != 0);
}

std::string MakeUuid(bool upper)
{
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < 36; ++i)
    {
        if (i == 8 || i == 13 || i == 18 || i == 23)
            out += '-';
        else if (i == 14)
            out += '4';
        else if (i == 19)
        {
            static const char kVariant[] = "89AB";
            out += upper ? kVariant[Below(4)] : static_cast<char>(kVariant[Below(4)] + 0x20);
        }
        else
            out += HexChar(upper);
    }
    return out;
}

// Replaces `count` hex characters right behind `anchor`. Missing anchor or a
// non hex character at the value position leaves the string untouched there
// and reports false, so the caller can fall back to a plain run replacement.
bool RandomizeAfter(std::string& text, const char* anchor, std::size_t count)
{
    const std::size_t at = text.find(anchor);
    if (at == std::string::npos)
        return false;
    const std::size_t start = at + std::strlen(anchor);
    if (start + count > text.size())
        return false;
    for (std::size_t i = 0; i < count; ++i)
    {
        if (!IsHex(text[start + i]))
            return false;
        text[start + i] = HexLike(text[start + i]);
    }
    return true;
}

// Every hex character of the part behind the last backslash: the instance
// path of a device id.
void RandomizeTail(std::string& text)
{
    const std::size_t slash = text.find_last_of('\\');
    if (slash == std::string::npos)
        return;
    for (std::size_t i = slash + 1; i < text.size(); ++i)
    {
        if (IsHex(text[i]))
            text[i] = HexLike(text[i]);
    }
}

// Device instance paths end in `<bus>&<8 hex>&0&<number>` (bus instances) or
// `...&0&0000` (HID). The middle digit is always zero and the last group is
// decimal, which the per character randomizer alone does not reproduce.
void RealizeTail(std::string& text)
{
    std::size_t at = text.find_last_of('\\');
    if (at == std::string::npos)
        return;
    ++at;
    for (unsigned segment = 0; at <= text.size() && segment < 4; ++segment)
    {
        std::size_t end = text.find('&', at);
        if (end == std::string::npos)
            end = text.size();
        if (segment == 2)
        {
            for (std::size_t i = at; i < end; ++i)
                text[i] = '0';
        }
        else if (segment == 3)
        {
            for (std::size_t i = at; i < end; ++i)
            {
                if (IsHex(text[i]))
                    text[i] = static_cast<char>('0' + Below(10));
            }
        }
        else
        {
            for (std::size_t i = at; i < end; ++i)
            {
                if (IsHex(text[i]))
                    text[i] = HexLike(text[i]);
            }
        }
        at = end + 1;
    }
}

// The real instance tail is fixed per device class: the client writes
// `\<bus>&<8 hex>&0&0008` for PCI and `\7&<8 hex>&0&0000` for HID.
void ForceTail(std::string& text, const char* bus, const char* last)
{
    const std::size_t slash = text.find_last_of('\\');
    if (slash == std::string::npos)
        return;
    const std::size_t total = text.size();
    std::string tail = text.substr(0, slash + 1);
    tail += bus;
    tail += '&';
    for (int i = 0; i < 8; ++i)
        tail += HexChar(true);
    tail += "&0&";
    tail += last;
    // A live field can be a byte longer than the reference shape; keep the
    // payload length exact instead of letting the field shrink.
    if (tail.size() < total)
        tail.append(total - tail.size(), '0');
    else if (tail.size() > total)
        tail.resize(total);
    text.swap(tail);
}

// Fallback for an unknown layout: randomizes every run of two or more hex
// characters that also contains a digit, so words like "PCI", "VEN" or
// "SUBSYS" survive while values still change.
void RandomizeRuns(std::string& text)
{
    std::size_t at = 0;
    while (at < text.size())
    {
        if (!IsHex(text[at]))
        {
            ++at;
            continue;
        }
        const std::size_t start = at;
        bool digit = false;
        while (at < text.size() && IsHex(text[at]))
        {
            digit = digit || IsDigit(text[at]);
            ++at;
        }
        if (!digit || at - start < 2)
            continue;
        for (std::size_t i = start; i < at; ++i)
            text[i] = HexLike(text[i]);
    }
}

const char* const kCpuNames[] = {
    "Intel(R) Core(TM) i5-10400F CPU @ 2.90GHz",
    "Intel(R) Core(TM) i5-10600K CPU @ 4.10GHz",
    "Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz",
    "Intel(R) Core(TM) i9-10900K CPU @ 3.70GHz",
    "11th Gen Intel(R) Core(TM) i5-11400F @ 2.60GHz",
    "11th Gen Intel(R) Core(TM) i7-11700K @ 3.60GHz",
    "11th Gen Intel(R) Core(TM) i9-11900K @ 3.50GHz",
    "12th Gen Intel(R) Core(TM) i3-12100F",
    "12th Gen Intel(R) Core(TM) i5-12400F",
    "12th Gen Intel(R) Core(TM) i5-12600K",
    "12th Gen Intel(R) Core(TM) i7-12700K",
    "12th Gen Intel(R) Core(TM) i9-12900K",
    "13th Gen Intel(R) Core(TM) i5-13400F",
    "13th Gen Intel(R) Core(TM) i5-13600K",
    "13th Gen Intel(R) Core(TM) i7-13700K",
    "13th Gen Intel(R) Core(TM) i9-13900K",
    "14th Gen Intel(R) Core(TM) i5-14400F",
    "14th Gen Intel(R) Core(TM) i5-14600K",
    "14th Gen Intel(R) Core(TM) i7-14700K",
    "14th Gen Intel(R) Core(TM) i9-14900K",
    "Intel(R) Core(TM) Ultra 5 245K",
    "Intel(R) Core(TM) Ultra 7 265K",
    "Intel(R) Core(TM) Ultra 9 285K",
    "AMD Ryzen 3 3100 4-Core Processor",
    "AMD Ryzen 5 3600 6-Core Processor",
    "AMD Ryzen 5 5500 6-Core Processor",
    "AMD Ryzen 5 5600X 6-Core Processor",
    "AMD Ryzen 7 3700X 8-Core Processor",
    "AMD Ryzen 7 5700X 8-Core Processor",
    "AMD Ryzen 7 5800X3D 8-Core Processor",
    "AMD Ryzen 9 3900X 12-Core Processor",
    "AMD Ryzen 9 5900X 12-Core Processor",
    "AMD Ryzen 9 5950X 16-Core Processor",
    "AMD Ryzen 5 7600X 6-Core Processor",
    "AMD Ryzen 7 7700X 8-Core Processor",
    "AMD Ryzen 7 7800X3D 8-Core Processor",
    "AMD Ryzen 9 7950X3D 16-Core Processor",
};

const char* const kGpuNames[] = {
    "NVIDIA GeForce GTX 1050 Ti",
    "NVIDIA GeForce GTX 1060 6GB",
    "NVIDIA GeForce GTX 1070 Ti",
    "NVIDIA GeForce GTX 1080 Ti",
    "NVIDIA GeForce GTX 1650 SUPER",
    "NVIDIA GeForce GTX 1660 SUPER",
    "NVIDIA GeForce GTX 1660 Ti",
    "NVIDIA GeForce RTX 2060",
    "NVIDIA GeForce RTX 2060 SUPER",
    "NVIDIA GeForce RTX 2070 SUPER",
    "NVIDIA GeForce RTX 2080 SUPER",
    "NVIDIA GeForce RTX 2080 Ti",
    "NVIDIA GeForce RTX 3050",
    "NVIDIA GeForce RTX 3060",
    "NVIDIA GeForce RTX 3060 Ti",
    "NVIDIA GeForce RTX 3070",
    "NVIDIA GeForce RTX 3070 Ti",
    "NVIDIA GeForce RTX 3080",
    "NVIDIA GeForce RTX 3080 Ti",
    "NVIDIA GeForce RTX 3090 Ti",
    "NVIDIA GeForce RTX 4060",
    "NVIDIA GeForce RTX 4060 Ti",
    "NVIDIA GeForce RTX 4070 SUPER",
    "NVIDIA GeForce RTX 4070 Ti SUPER",
    "NVIDIA GeForce RTX 4080 SUPER",
    "NVIDIA GeForce RTX 4090",
    "AMD Radeon RX 570",
    "AMD Radeon RX 580",
    "AMD Radeon RX 5500 XT",
    "AMD Radeon RX 5600 XT",
    "AMD Radeon RX 5700 XT",
    "AMD Radeon RX 6600 XT",
    "AMD Radeon RX 6650 XT",
    "AMD Radeon RX 6700 XT",
    "AMD Radeon RX 6750 XT",
    "AMD Radeon RX 6800 XT",
    "AMD Radeon RX 6900 XT",
    "AMD Radeon RX 7600 XT",
    "AMD Radeon RX 7700 XT",
    "AMD Radeon RX 7800 XT",
    "AMD Radeon RX 7900 XTX",
    "Intel(R) Arc(TM) A580 Graphics",
    "Intel(R) Arc(TM) A750 Graphics",
    "Intel(R) Arc(TM) A770 Graphics",
};

const char* const kOsNames[] = {
    "Windows 10",
    "Windows 11",
    "Windows 12",
    "Windows 10 ",
    "Windows 11 ",
    "Microsoft Windows 10 Pro",
    "Microsoft Windows 10 Pro 19045",
    "Microsoft Windows 11 Pro",
    "Microsoft Windows 11 Pro 22631",
};

// Moves the last alphanumeric character to another one of the same class, so a
// value that still equals the real one becomes different without changing its
// shape or length.
void Nudge(std::string& text)
{
    for (std::size_t i = text.size(); i-- > 0;)
    {
        const char c = text[i];
        if (IsLetter(c))
        {
            char replacement = c;
            while (replacement == c)
                replacement = RandomLetter();
            text[i] = replacement;
            return;
        }
        if (IsDigit(c))
        {
            text[i] = static_cast<char>('0' + (c - '0' + 1 + Below(9)) % 10);
            return;
        }
    }
}

std::string FitName(const char* const* list, std::size_t count, std::size_t length,
                    const std::string& original, Seen& seen)
{
    std::vector<const char*> exact;
    for (std::size_t i = 0; i < count; ++i)
    {
        if (std::strlen(list[i]) == length && original != list[i])
            exact.push_back(list[i]);
    }
    if (!exact.empty())
    {
        for (int attempt = 0; attempt < 16; ++attempt)
        {
            const char* pick = exact[Below(static_cast<std::uint32_t>(exact.size()))];
            if (!seen.Has(pick))
                return pick;
        }
    }

    const char* pick = list[Below(static_cast<std::uint32_t>(count))];
    std::string text(pick);
    if (text.size() > length)
        text.resize(length);
    else if (text.size() < length)
        text.append(length - text.size(), ' ');

    // The only candidate at this length may be the real one: move it.
    if (text == original && !text.empty())
        Nudge(text);
    return text;
}

std::string TemplateOf(Kind kind, std::size_t length)
{
    switch (kind)
    {
    case Kind::Pci:
    {
        std::string text = "PCI\\VEN_10DE&DEV_2489&SUBSYS_405A1458&REV_A1\\4&2E6F6D9A&0&00083";
        while (text.size() < length)
            text += '0';
        if (text.size() > length)
            text.resize(length);
        return text;
    }
    case Kind::Hid:
    {
        std::string text = "HID\\VID_04D9&PID_D008&MI_01&COL01\\7&38F6AD5A&0&0000";
        while (text.size() < length)
            text += '0';
        if (text.size() > length)
            text.resize(length);
        return text;
    }
    case Kind::Display:
    {
        std::string text = "DISPLAY\\XMI27B7\\5&31f48e9c&0&UID4352_0";
        while (text.size() < length)
            text += '0';
        if (text.size() > length)
            text.resize(length);
        return text;
    }
    case Kind::Guid:
        return "XXXXXXXX-XXXX-4XXX-8XXX-XXXXXXXXXXXX";
    case Kind::Recording:
        return "{0.0.1.00000000}.{xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx}";
    case Kind::CpuName:
    {
        Seen seen;
        return FitName(kCpuNames, sizeof(kCpuNames) / sizeof(kCpuNames[0]), length, "", seen);
    }
    case Kind::GpuName:
    {
        Seen seen;
        return FitName(kGpuNames, sizeof(kGpuNames) / sizeof(kGpuNames[0]), length, "", seen);
    }
    case Kind::OsName:
    {
        Seen seen;
        return FitName(kOsNames, sizeof(kOsNames) / sizeof(kOsNames[0]), length, "", seen);
    }
    case Kind::Short:
    {
        std::string text = "empty";
        while (text.size() < length)
            text += '0';
        if (text.size() > length)
            text.resize(length);
        return text;
    }
    default:
        return std::string(length, '0');
    }
}

std::string Generate(Kind kind, std::size_t length, const std::string& original, Seen& seen,
                     bool upperHint = false)
{
    if (kind == Kind::CpuName)
        return FitName(kCpuNames, sizeof(kCpuNames) / sizeof(kCpuNames[0]), length, original, seen);
    if (kind == Kind::GpuName)
        return FitName(kGpuNames, sizeof(kGpuNames) / sizeof(kGpuNames[0]), length, original, seen);
    if (kind == Kind::OsName)
        return FitName(kOsNames, sizeof(kOsNames) / sizeof(kOsNames[0]), length, original, seen);

    std::string text = original;
    if (text.empty())
        text = TemplateOf(kind, length);
    if (text.size() != length)
        text = TemplateOf(kind, length);

    switch (kind)
    {
    case Kind::Guid:
        return MakeUuid(original.empty() || original.find_first_of("ABCDEF") != std::string::npos);

    case Kind::Recording:
    {
        static const char kPrefix[] = "{0.0.1.00000000}.{";
        const bool upper = text.find_first_of("ABCDEF") != std::string::npos;
        return std::string(kPrefix) + MakeUuid(upper) + '}';
    }

    case Kind::CpuId:
    {
        // Keep the vendor signature: the leaf half identifies the vendor, so an
        // Intel value stays Intel and only the model/stepping half changes. A
        // missing or all zero half gets one of the real signatures instead.
        std::string out;
        bool vendor = text.size() >= 8;
        bool zero = vendor;
        for (std::size_t i = 0; vendor && i < 8; ++i)
        {
            vendor = IsHex(text[i]);
            zero = zero && text[i] == '0';
        }
        if (vendor && !zero)
            out = text.substr(0, 8);
        else
            // No live sample yet: Intel is by far the most common vendor, so
            // start there and let the first real packet correct an AMD host.
            out = "BFEBFBFF";
        for (char& c : out)
        {
            if (c >= 'a' && c <= 'f')
                c = static_cast<char>(c - 0x20);
        }
        while (out.size() < length)
            out += HexChar(true);
        if (out.size() > length)
            out.resize(length);
        return out;
    }

    case Kind::Serial:
        for (std::size_t i = 0; i < text.size(); ++i)
            text[i] = HexChar(true);
        return text;

    case Kind::Short:
        // Mirror the live field (normally "empty"); only fall back to the
        // template when the prelude could not keep the length.
        return text;

    case Kind::Hash:
    {
        // A hash carries one casing style (upper or lower); keep it. Mixed or
        // digit-only values fall back to a per character / random choice.
        bool upper = false;
        bool lower = false;
        for (const char c : text)
        {
            upper = upper || (c >= 'A' && c <= 'F');
            lower = lower || (c >= 'a' && c <= 'f');
        }
        for (std::size_t i = 0; i < text.size(); ++i)
        {
            if (!IsHex(text[i]))
                continue;
            if (upper != lower)
                text[i] = HexChar(upper);
            else if (upper && lower)
                text[i] = HexLike(text[i]);
            else
                // Digit-only template with no live sample: use the casing the
                // client uses at this position.
                text[i] = HexChar(upperHint);
        }
        return text;
    }

    case Kind::Pci:
    {
        const bool shape = RandomizeAfter(text, "VEN_", 4)
                        && RandomizeAfter(text, "DEV_", 4)
                        && RandomizeAfter(text, "SUBSYS_", 8)
                        && RandomizeAfter(text, "REV_", 2);
        if (!shape)
            text = TemplateOf(kind, length);
        else
        {
            RandomizeAfter(text, "VEN_", 4);
            RandomizeAfter(text, "DEV_", 4);
            RandomizeAfter(text, "SUBSYS_", 8);
            RandomizeAfter(text, "REV_", 2);
        }
        ForceTail(text, "4", "0008");
        for (char& c : text)
        {
            if (c >= 'a' && c <= 'f')
                c = static_cast<char>(c - 0x20);
        }
        return text;
    }

    case Kind::Hid:
    {
        const bool shape = RandomizeAfter(text, "VID_", 4) && RandomizeAfter(text, "PID_", 4);
        if (!shape)
            text = TemplateOf(kind, length);
        RandomizeAfter(text, "VID_", 4);
        RandomizeAfter(text, "PID_", 4);
        // MI_ is an interface number (00..1F) and COL a collection number
        // (01..FF); both are two hex digits that practically start with 0.
        auto fixNumber = [&text](const char* anchor, bool leadingZero)
        {
            const std::size_t at = text.find(anchor);
            const std::size_t len = std::strlen(anchor);
            if (at == std::string::npos || at + len + 1 >= text.size()
                || !IsHex(text[at + len]) || !IsHex(text[at + len + 1]))
                return;
            text[at + len + 1] = HexChar(true);
            if (leadingZero)
                text[at + len] = '0';
        };
        fixNumber("MI_", true);
        fixNumber("COL", false);
        ForceTail(text, "7", "0000");
        for (char& c : text)
        {
            if (c >= 'a' && c <= 'f')
                c = static_cast<char>(c - 0x20);
        }
        return text;
    }

    case Kind::Display:
    {
        // DISPLAY\<3 letter vendor><4 hex>\5&<8 hex>&0&UID<digits>_0. The
        // vendor block is upper case, the instance path lower case, and the
        // trailing "_0" stays as is.
        if (text.size() > 12 && text.compare(0, 8, "DISPLAY\\") == 0)
        {
            for (std::size_t i = 8; i < 11 && i < text.size(); ++i)
                text[i] = RandomLetter();
            for (std::size_t i = 11; i < 15 && i < text.size(); ++i)
            {
                if (IsHex(text[i]))
                    text[i] = HexChar(true);
            }
        }
        const std::size_t instance = text.find("5&");
        if (instance != std::string::npos)
        {
            for (std::size_t i = instance + 2; i < instance + 10 && i < text.size(); ++i)
            {
                if (IsHex(text[i]))
                    text[i] = HexChar(false);
            }
        }
        else
            RealizeTail(text);

        const std::size_t uid = text.find("UID");
        if (uid != std::string::npos)
        {
            for (std::size_t i = uid + 3; i + 2 < text.size() && IsDigit(text[i]); ++i)
                text[i] = static_cast<char>('0' + Below(10));
        }
        return text;
    }

    case Kind::CpuName:
    case Kind::GpuName:
    case Kind::OsName:
        return text;
    }
    return text;
}

std::string ValueFor(Kind kind, std::size_t length, const std::string& original, Seen& seen,
                     bool upperHint = false)
{
    // A mirrored field is allowed to equal the real value and its sibling, so
    // those two checks are skipped for it.
    const bool mirrors = Mirrors(kind);
    std::string text;
    for (int attempt = 0; attempt < 64; ++attempt)
    {
        text = Generate(kind, length, original, seen, upperHint);
        if (text.size() != length)
            continue;
        if (!mirrors && !original.empty() && text == original)
            continue;
        if (!Fits(kind, text, length))
            continue;
        if (!mirrors && seen.Has(text))
            continue;
        break;
    }
    if (text.size() != length || !Fits(kind, text, length))
    {
        // Last resort: keep the shape and force a difference.
        text = original.empty() || original.size() != length ? TemplateOf(kind, length) : original;
        for (std::size_t i = 0; i < text.size(); ++i)
        {
            if (IsHex(text[i]))
            {
                text[i] = HexLike(text[i]);
                break;
            }
        }
        if (!mirrors)
            Nudge(text);
    }
    return text;
}

// ---------------------------------------------------------------------------
// JSON store
// ---------------------------------------------------------------------------

std::string JsonEscape(const std::string& text)
{
    std::string out;
    out.reserve(text.size() + 8);
    for (const char c : text)
    {
        if (c == '\\' || c == '"')
        {
            out += '\\';
            out += c;
        }
        else if (static_cast<unsigned char>(c) < 0x20)
        {
            char part[8];
            std::snprintf(part, sizeof(part), "\\u%04X", static_cast<unsigned>(c));
            out += part;
        }
        else
            out += c;
    }
    return out;
}

int HexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

class Reader
{
public:
    explicit Reader(const std::string& text) : text_(text) {}

    void Space()
    {
        while (at_ < text_.size() && (text_[at_] == ' ' || text_[at_] == '\r'
               || text_[at_] == '\n' || text_[at_] == '\t'))
            ++at_;
    }

    bool Take(char expected)
    {
        Space();
        if (at_ >= text_.size() || text_[at_] != expected)
            return false;
        ++at_;
        return true;
    }

    bool Integer(unsigned long& value)
    {
        Space();
        if (at_ >= text_.size() || !IsDigit(text_[at_]))
            return false;
        value = 0;
        while (at_ < text_.size() && IsDigit(text_[at_]))
        {
            value = value * 10 + static_cast<unsigned long>(text_[at_] - '0');
            if (value > 0x10000)
                return false;
            ++at_;
        }
        return true;
    }

    bool Bool(bool& value)
    {
        Space();
        if (text_.compare(at_, 4, "true") == 0)
        {
            at_ += 4;
            value = true;
            return true;
        }
        if (text_.compare(at_, 5, "false") == 0)
        {
            at_ += 5;
            value = false;
            return true;
        }
        return false;
    }

    bool String(std::string& value)
    {
        Space();
        if (at_ >= text_.size() || text_[at_] != '"')
            return false;
        ++at_;
        value.clear();
        while (at_ < text_.size())
        {
            const char c = text_[at_++];
            if (c == '"')
                return true;
            if (c != '\\')
            {
                value += c;
                continue;
            }
            if (at_ >= text_.size())
                return false;
            const char escape = text_[at_++];
            switch (escape)
            {
            case '"': value += '"'; break;
            case '\\': value += '\\'; break;
            case '/': value += '/'; break;
            case 'b': value += '\b'; break;
            case 'f': value += '\f'; break;
            case 'n': value += '\n'; break;
            case 'r': value += '\r'; break;
            case 't': value += '\t'; break;
            case 'u':
            {
                if (at_ + 4 > text_.size())
                    return false;
                unsigned code = 0;
                for (int i = 0; i < 4; ++i)
                {
                    const int nibble = HexNibble(text_[at_ + static_cast<std::size_t>(i)]);
                    if (nibble < 0)
                        return false;
                    code = code << 4 | static_cast<unsigned>(nibble);
                }
                at_ += 4;
                if (code < 0x80)
                    value += static_cast<char>(code);
                else if (code < 0x800)
                {
                    value += static_cast<char>(0xC0 | (code >> 6));
                    value += static_cast<char>(0x80 | (code & 0x3F));
                }
                else
                {
                    value += static_cast<char>(0xE0 | (code >> 12));
                    value += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
                    value += static_cast<char>(0x80 | (code & 0x3F));
                }
                break;
            }
            default:
                return false;
            }
        }
        return false;
    }

    void Skip()
    {
        Space();
        if (at_ >= text_.size())
            return;
        const char c = text_[at_];
        if (c == '"')
        {
            std::string ignored;
            String(ignored);
            return;
        }
        if (c == '{' || c == '[')
        {
            const char close = c == '{' ? '}' : ']';
            ++at_;
            for (;;)
            {
                Space();
                if (at_ >= text_.size())
                    return;
                if (text_[at_] == close)
                {
                    ++at_;
                    return;
                }
                Skip();
                Space();
                if (at_ < text_.size() && (text_[at_] == ',' || text_[at_] == ':'))
                    ++at_;
            }
        }
        while (at_ < text_.size() && text_[at_] != ',' && text_[at_] != '}'
               && text_[at_] != ']')
            ++at_;
    }

    bool Done()
    {
        Space();
        return at_ >= text_.size();
    }

    char Peek()
    {
        Space();
        return at_ < text_.size() ? text_[at_] : '\0';
    }

private:
    const std::string& text_;
    std::size_t at_ = 0;
};

bool SaveLocked();

void RegenerateLocked(unsigned type, const std::vector<std::size_t>& lengths,
                      const std::vector<std::string>& originals, const char* reason,
                      bool confirmed = true)
{
    const Layout* layout = LayoutOf(type);
    if (layout == nullptr)
        return;
    ++g_regenerations;

    Spec& target = g_specs[type];
    if (!lengths.empty())
        target.lengths = lengths;
    if (target.lengths.size() != layout->count)
        return;

    Core::Console::Log("[spoof] generating identity for packet 0x%02X (%s)", type, reason);
    Seen seen;
    std::vector<std::string> values;
    values.reserve(layout->count);
    for (std::size_t i = 0; i < layout->count; ++i)
    {
        const std::string original = i < originals.size() ? originals[i] : std::string();
        values.push_back(ValueFor(layout->kind[i], target.lengths[i], original, seen,
                                  layout->upper[i]));
        seen.Add(values.back());
    }
    if (type == kHwidPacket && values.size() > kHwidIndex)
    {
        const std::string hwid = HwidFromStoreLocked();
        if (hwid.size() == values[kHwidIndex].size())
            values[kHwidIndex] = hwid;
    }
    target.values = values;
    target.confirmed = confirmed;

    // A fresh 0x00 triple invalidates the stored 0x04 hash.
    if (type == kHwidSource)
        RefreshHwidLocked();
}

bool SaveLocked()
{
    char header[64];
    std::snprintf(header, sizeof(header), "{\n  \"schema\": %u,\n", kSchema);
    std::string text = header;
    text += "  \"note\": \"generated identity; wrong lengths or format are repaired on the fly\",\n";
    text += "  \"packets\": {\n";
    bool first = true;
    for (const auto& entry : g_specs)
    {
        const Layout* layout = LayoutOf(entry.first);
        if (layout == nullptr || entry.second.values.size() != layout->count
            || entry.second.values.size() != entry.second.lengths.size())
            continue;
        if (!first)
            text += ",\n";
        first = false;
        char key[16];
        std::snprintf(key, sizeof(key), "    \"%02X\": {\n", entry.first);
        text += key;
        text += "      \"confirmed\": ";
        text += entry.second.confirmed ? "true" : "false";
        text += ",\n      \"lengths\": [";
        for (std::size_t i = 0; i < entry.second.lengths.size(); ++i)
        {
            char part[16];
            std::snprintf(part, sizeof(part), "%s%zu", i ? ", " : "",
                          entry.second.lengths[i]);
            text += part;
        }
        text += "],\n      \"fields\": [";
        for (std::size_t i = 0; i < entry.second.values.size(); ++i)
        {
            text += i ? ", \"" : "\n        \"";
            text += JsonEscape(entry.second.values[i]);
            text += '"';
        }
        text += "\n      ]\n    }";
    }
    text += "\n  }\n}\n";

    const std::string temp = g_path + ".tmp";
    HANDLE file = CreateFileA(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
    {
        Core::Console::Log("[spoof] ERROR cannot write %s (Win32 %lu)", temp.c_str(),
                           static_cast<unsigned long>(GetLastError()));
        return false;
    }
    DWORD written = 0;
    const bool ok = WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written,
                              nullptr) != 0 && written == text.size();
    FlushFileBuffers(file);
    CloseHandle(file);
    if (!ok)
    {
        Core::Console::Log("[spoof] ERROR short write to %s", temp.c_str());
        DeleteFileA(temp.c_str());
        return false;
    }
    if (!MoveFileExA(temp.c_str(), g_path.c_str(), MOVEFILE_REPLACE_EXISTING))
    {
        Core::Console::Log("[spoof] ERROR cannot replace %s (Win32 %lu)", g_path.c_str(),
                           static_cast<unsigned long>(GetLastError()));
        DeleteFileA(temp.c_str());
        return false;
    }
    Core::Console::Log("[spoof] identity stored: %s (%zu bytes, %zu packet type(s))",
                       g_path.c_str(), text.size(), g_specs.size());
    return true;
}

bool ReadFileText(const std::string& path, std::string& text)
{
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 256 * 1024)
    {
        CloseHandle(file);
        return false;
    }
    text.resize(static_cast<std::size_t>(size.QuadPart));
    DWORD read = 0;
    const bool ok = ReadFile(file, text.data(), static_cast<DWORD>(text.size()), &read,
                             nullptr) != 0 && read == text.size();
    CloseHandle(file);
    return ok;
}

bool LoadLocked(std::string& error)
{
    std::string text;
    if (!ReadFileText(g_path, text))
    {
        error = "unreadable";
        return false;
    }

    Reader reader(text);
    if (!reader.Take('{'))
    {
        error = "not an object";
        return false;
    }

    bool schema = false;
    bool packets = false;
    g_specs.clear();

    for (;;)
    {
        const char next = reader.Peek();
        if (next == '}')
        {
            reader.Take('}');
            break;
        }
        if (next == '\0')
        {
            error = "unexpected end";
            return false;
        }

        std::string key;
        if (!reader.String(key) || !reader.Take(':'))
        {
            error = "malformed key";
            return false;
        }
        if (key == "schema")
        {
            unsigned long value = 0;
            if (!reader.Integer(value) || value != kSchema)
            {
                error = "unsupported schema";
                return false;
            }
            schema = true;
        }
        else if (key == "packets")
        {
            if (!reader.Take('{'))
            {
                error = "packets is not an object";
                return false;
            }
            packets = true;
            for (;;)
            {
                const char packetNext = reader.Peek();
                if (packetNext == '}')
                {
                    reader.Take('}');
                    break;
                }
                if (packetNext == '\0')
                {
                    error = "unexpected end in packets";
                    return false;
                }

                std::string typeText;
                if (!reader.String(typeText) || typeText.size() != 2)
                {
                    error = "bad packet type";
                    return false;
                }
                const int hiNibble = HexNibble(typeText[0]);
                const int loNibble = HexNibble(typeText[1]);
                if (hiNibble < 0 || loNibble < 0)
                {
                    error = "bad packet type";
                    return false;
                }
                const unsigned type = static_cast<unsigned>(hiNibble << 4 | loNibble);
                const Layout* layout = LayoutOf(type);
                if (layout == nullptr)
                {
                    error = "unknown packet type";
                    return false;
                }
                if (!reader.Take(':') || !reader.Take('{'))
                {
                    error = "packet is not an object";
                    return false;
                }

                Spec spec;
                for (;;)
                {
                    const char fieldNext = reader.Peek();
                    if (fieldNext == '}')
                    {
                        reader.Take('}');
                        break;
                    }
                    if (fieldNext == '\0')
                    {
                        error = "unexpected end in packet";
                        return false;
                    }

                    std::string field;
                    if (!reader.String(field) || !reader.Take(':'))
                    {
                        error = "malformed packet key";
                        return false;
                    }
                    if (field == "lengths")
                    {
                        if (!reader.Take('['))
                        {
                            error = "lengths is not an array";
                            return false;
                        }
                        for (;;)
                        {
                            const char item = reader.Peek();
                            if (item == ']')
                            {
                                reader.Take(']');
                                break;
                            }
                            unsigned long value = 0;
                            if (!reader.Integer(value) || value == 0 || value > 4096)
                            {
                                error = "bad length";
                                return false;
                            }
                            spec.lengths.push_back(static_cast<std::size_t>(value));
                            if (reader.Peek() == ',')
                                reader.Take(',');
                        }
                    }
                    else if (field == "confirmed")
                    {
                        if (!reader.Bool(spec.confirmed))
                        {
                            error = "confirmed is not a boolean";
                            return false;
                        }
                    }
                    else if (field == "fields")
                    {
                        if (!reader.Take('['))
                        {
                            error = "fields is not an array";
                            return false;
                        }
                        for (;;)
                        {
                            const char item = reader.Peek();
                            if (item == ']')
                            {
                                reader.Take(']');
                                break;
                            }
                            std::string value;
                            if (!reader.String(value))
                            {
                                error = "bad field";
                                return false;
                            }
                            spec.values.push_back(value);
                            if (reader.Peek() == ',')
                                reader.Take(',');
                        }
                    }
                    else
                        reader.Skip();

                    if (reader.Peek() == ',')
                        reader.Take(',');
                }

                if (spec.lengths.size() != layout->count || spec.values.size() != layout->count)
                {
                    error = "field count mismatch";
                    return false;
                }
                for (std::size_t i = 0; i < layout->count; ++i)
                {
                    if (spec.lengths[i] != spec.values[i].size())
                    {
                        error = "length does not match the value";
                        return false;
                    }
                    if (!Fits(layout->kind[i], spec.values[i], spec.lengths[i]))
                    {
                        error = "value does not match the field format";
                        return false;
                    }
                }
                Seen seen;
                for (std::size_t i = 0; i < spec.values.size(); ++i)
                {
                    const std::string& value = spec.values[i];
                    // The mirrored fields of 0x0D are both "empty" live and in
                    // the store, so they are allowed to repeat.
                    if (!Mirrors(layout->kind[i]) && seen.Has(value))
                    {
                        error = "duplicate value";
                        return false;
                    }
                    seen.Add(value);
                }
                g_specs[type] = spec;

                if (reader.Peek() == ',')
                    reader.Take(',');
            }
        }
        else
            reader.Skip();

        if (reader.Peek() == ',')
            reader.Take(',');
    }

    if (!schema || !packets || g_specs.empty())
    {
        error = "missing schema or packets";
        return false;
    }
    return true;
}

bool FileExists(const std::string& path)
{
    return GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::string ExecutableDirectory()
{
    char path[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    std::string text(path);
    const std::size_t slash = text.find_last_of("\\/");
    return slash == std::string::npos ? std::string() : text.substr(0, slash + 1);
}

bool DirectoryWritable(const std::string& directory)
{
    const std::string probe = directory + "amazing_spoof.tmp";
    HANDLE file = CreateFileA(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    CloseHandle(file);
    DeleteFileA(probe.c_str());
    return true;
}

struct FieldRef
{
    std::size_t offset;
    std::size_t length;
};

bool ParsePayload(const std::vector<std::uint8_t>& payload, const Layout& layout,
                  std::vector<FieldRef>& fields, std::string& error)
{
    if (payload.size() < 5 || payload[0] != 0x01 || payload[1] != 0x10)
    {
        error = "not a 01 10 identity body";
        return false;
    }
    // The count byte only covers the length prefixed fields; the trailing value
    // of these packets is announced by the flag instead.
    const unsigned prefixed = (layout.flags & 1) ? layout.count - 1 : layout.count;
    if (payload[3] != prefixed)
    {
        error = "field count changed";
        return false;
    }
    if (payload[4] != layout.flags)
    {
        error = "flags changed";
        return false;
    }

    std::size_t at = 5;
    for (unsigned i = 0; i < prefixed; ++i)
    {
        if (at + 2 > payload.size())
        {
            error = "truncated length";
            return false;
        }
        const std::size_t length = std::size_t(payload[at])
                                 | std::size_t(payload[at + 1]) << 8;
        at += 2;
        if (at + length > payload.size())
        {
            error = "truncated value";
            return false;
        }
        fields.push_back({at, length});
        at += length;
    }

    if (layout.flags & 1)
    {
        if (at >= payload.size())
        {
            error = "missing trailing value";
            return false;
        }
        // The last value of these packets carries no length prefix and runs to
        // the end of the body.
        fields.push_back({at, payload.size() - at});
    }
    else if (at != payload.size())
    {
        error = "trailing bytes after the last field";
        return false;
    }
    return true;
}

std::string Extract(const std::vector<std::uint8_t>& payload, const FieldRef& field)
{
    return std::string(reinterpret_cast<const char*>(payload.data() + field.offset),
                       field.length);
}

std::string HexOf(const std::string& value)
{
    static const char kDigits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size() * 3);
    for (const unsigned char c : value)
    {
        if (!out.empty())
            out += ' ';
        out += kDigits[c >> 4];
        out += kDigits[c & 0x0F];
    }
    return out;
}

std::string AsciiOf(const std::string& value)
{
    std::string out = value;
    for (char& c : out)
    {
        if (c < 0x20 || c > 0x7E)
            c = '.';
    }
    return out;
}

void Dump(const char* tag, unsigned type, const Layout& layout,
          const std::vector<std::uint8_t>& payload, const std::vector<FieldRef>& fields)
{
    Core::Console::Log("[%s] identity packet type 0x%02X, %zu field(s), payload %zu bytes",
                       tag, type, fields.size(), payload.size());
    for (std::size_t i = 0; i < fields.size(); ++i)
    {
        const std::string value = Extract(payload, fields[i]);
        Core::Console::Log("[%s] %zu. offset 0x%zX, length %zu, %s", tag, i + 1,
                           fields[i].offset, value.size(), layout.label[i]);
        Core::Console::Log("[%s]    hex   : %s", tag, HexOf(value).c_str());
        Core::Console::Log("[%s]    ascii : %s", tag, AsciiOf(value).c_str());
    }
}

void DumpStore()
{
    for (const auto& entry : g_specs)
    {
        char line[320];
        int used = std::snprintf(line, sizeof(line), "  %02X:", entry.first);
        for (const std::string& value : entry.second.values)
        {
            if (used < 0 || static_cast<std::size_t>(used) + 4 >= sizeof(line))
                break;
            const std::string cut = value.size() > 28 ? value.substr(0, 28) + ".." : value;
            used += std::snprintf(line + used, sizeof(line) - static_cast<std::size_t>(used),
                                  " %s", cut.c_str());
        }
        Core::Console::Log("[spoof]%s", line);
    }
}

} // namespace

bool Init(const std::string& dllDirectory)
{
    const std::lock_guard<std::mutex> hold(g_lock);
    if (g_initialized)
        return true;
    Seed();

    std::string directory = dllDirectory;
    if (directory.empty() || !DirectoryWritable(directory))
    {
        directory = ExecutableDirectory();
        Core::Console::Log("[spoof] DLL folder is not writable, the store falls back to %s",
                           directory.c_str());
    }
    if (!directory.empty() && directory.back() != '\\' && directory.back() != '/')
        directory += '\\';
    g_directory = directory;
    g_path = directory + "amazing_spoof.json";
    g_initialized = true;
    Core::Console::Log("[spoof] identity store: %s", g_path.c_str());

    if (FileExists(g_path))
    {
        std::string error;
        if (LoadLocked(error))
        {
            Core::Console::Log("[spoof] store loaded: %zu packet type(s)", g_specs.size());
            DumpStore();
            return true;
        }
        Core::Console::Log("[spoof] store is invalid (%s); deleting and generating again",
                           error.c_str());
        DeleteFileA(g_path.c_str());
        g_specs.clear();
    }
    else
        Core::Console::Log("[spoof] store does not exist yet; generating it");

    // The reference lengths of all five types are known from a live client, so
    // the file is complete before the first packet. A packet with other
    // lengths regenerates everything on its first occurrence.
    for (const Defaults& item : kDefaults)
    {
        Spec& spec = g_specs[item.type];
        spec.lengths.assign(item.length, item.length + item.count);
    }
    for (const Defaults& item : kDefaults)
        RegenerateLocked(item.type, {}, {}, "initial file", false);
    SaveLocked();
    return true;
}

bool Enabled()
{
    const std::lock_guard<std::mutex> hold(g_lock);
    return g_initialized;
}

std::string Path()
{
    const std::lock_guard<std::mutex> hold(g_lock);
    return g_path;
}

// Re-reads the store from disk; a broken file leaves the store empty, so the
// next Rewrite regenerates and rewrites it.
bool Reload()
{
    const std::lock_guard<std::mutex> hold(g_lock);
    if (!g_initialized)
        return false;
    g_specs.clear();
    std::string error;
    if (LoadLocked(error))
    {
        Core::Console::Log("[spoof] store reloaded: %zu packet type(s)", g_specs.size());
        DumpStore();
        return true;
    }
    Core::Console::Log("[spoof] reload found an invalid store (%s); the next packet"
                       " regenerates it", error.c_str());
    g_specs.clear();
    return true;
}

unsigned Replacements()
{
    const std::lock_guard<std::mutex> hold(g_lock);
    return g_replacements;
}

unsigned Regenerations()
{
    const std::lock_guard<std::mutex> hold(g_lock);
    return g_regenerations;
}

std::string DerivedHwid(const std::string& uuid, const std::string& cpuid,
                        const std::string& pnpDevice)
{
    return DigestText(uuid + cpuid + pnpDevice);
}

void RandomBytes(std::uint8_t* out, std::size_t size)
{
    const std::lock_guard<std::mutex> hold(g_lock);
    for (std::size_t i = 0; i < size; ++i)
        out[i] = static_cast<std::uint8_t>(SplitMix(g_random) >> 24);
}

bool Rewrite(std::vector<std::uint8_t>& payload)
{
    const std::lock_guard<std::mutex> hold(g_lock);
    if (!g_initialized || payload.size() < 5 || payload[0] != 0x01 || payload[1] != 0x10)
        return false;

    const unsigned type = payload[2];
    const Layout* layout = LayoutOf(type);
    if (layout == nullptr)
        return false;

    std::vector<FieldRef> fields;
    std::string error;
    if (!ParsePayload(payload, *layout, fields, error))
    {
        Core::Console::Log("[spoof] identity packet 0x%02X skipped: %s", type, error.c_str());
        return false;
    }

    std::vector<std::string> originals;
    originals.reserve(fields.size());
    for (const FieldRef& field : fields)
        originals.push_back(Extract(payload, field));

    // The store counts as valid only while every single value still matches the
    // live packet, differs from the real one and keeps its format.
    std::vector<std::size_t> lengths;
    lengths.reserve(fields.size());
    bool regenerate = false;
    std::string reason;
    auto found = g_specs.find(type);
    if (found == g_specs.end())
    {
        regenerate = true;
        reason = "no entry for this packet type";
    }
    else if (!found->second.confirmed)
    {
        // The type was generated before any live packet existed, so its values
        // are guesses. Regenerate once now that the real ones are known.
        for (const FieldRef& field : fields)
            lengths.push_back(field.length);
        regenerate = true;
        reason = "first live packet";
    }
    else
    {
        for (std::size_t i = 0; i < fields.size(); ++i)
        {
            lengths.push_back(fields[i].length);
            if (found->second.values.size() != fields.size())
            {
                regenerate = true;
                reason = "field count differs from the store";
                break;
            }
            if (found->second.values[i].size() != fields[i].length)
            {
                regenerate = true;
                reason = "field " + std::to_string(i + 1) + " length changed";
                break;
            }
            if (!Fits(layout->kind[i], found->second.values[i], fields[i].length))
            {
                regenerate = true;
                reason = "field " + std::to_string(i + 1) + " format is wrong";
                break;
            }
            if (IsDerivedField(type, i))
            {
                // The digest is always lower case, so the original casing is
                // irrelevant; only the derivation itself is checked.
                const std::string expected = HwidFromStoreLocked();
                if (!expected.empty() && expected != found->second.values[i])
                {
                    regenerate = true;
                    reason = "field " + std::to_string(i + 1) + " hardware hash is stale";
                    break;
                }
            }
            else if (!Matches(layout->kind[i], originals[i], found->second.values[i]))
            {
                regenerate = true;
                reason = std::string("field ") + std::to_string(i + 1) + ' '
                       + MismatchReason(layout->kind[i]);
                break;
            }
            if (!Mirrors(layout->kind[i]) && !IsDerivedField(type, i)
                && found->second.values[i] == originals[i])
            {
                regenerate = true;
                reason = "field " + std::to_string(i + 1) + " still holds the real value";
                break;
            }
        }
    }
    if (lengths.size() != fields.size())
    {
        lengths.clear();
        for (const FieldRef& field : fields)
            lengths.push_back(field.length);
    }

    if (regenerate)
    {
        Core::Console::Log(reason == "first live packet"
                               ? "[spoof] identity packet 0x%02X: first live packet, adjusting"
                               : "[spoof] identity store rejected: 0x%02X, %s",
                           type, reason.c_str());
        DeleteFileA(g_path.c_str());
        RegenerateLocked(type, lengths, originals, reason.c_str());
        if (!SaveLocked())
            Core::Console::Log("[spoof] values stay in memory only for this run");
        found = g_specs.find(type);
    }

    if (found == g_specs.end() || found->second.values.size() != fields.size())
    {
        Core::Console::Log("[spoof] identity packet 0x%02X skipped: store has no usable values",
                           type);
        return false;
    }

    // The 0x00 triple may have been regenerated after 0x04 was stored; always
    // recompute the hash so what leaves here matches what the server will hash.
    if (IsDerivedField(type, kHwidIndex))
        RefreshHwidLocked();

    for (std::size_t i = 0; i < fields.size(); ++i)
    {
        if (found->second.values[i].size() != fields[i].length
            || !Fits(layout->kind[i], found->second.values[i], fields[i].length)
            || (!IsDerivedField(type, i)
                && !Matches(layout->kind[i], originals[i], found->second.values[i]))
            || (!Mirrors(layout->kind[i]) && !IsDerivedField(type, i)
                && found->second.values[i] == originals[i]))
        {
            Core::Console::Log("[spoof] identity packet 0x%02X skipped: field %zu unusable",
                               type, i + 1);
            return false;
        }
    }

    Dump("SEND ORIGINAL", type, *layout, payload, fields);

    for (std::size_t i = 0; i < fields.size(); ++i)
        std::memcpy(payload.data() + fields[i].offset, found->second.values[i].data(),
                    fields[i].length);

    Dump("SEND REPLACEMENT", type, *layout, payload, fields);
    ++g_replacements;
    Core::Console::Log("[spoof] identity packet 0x%02X replaced from %s", type,
                       regenerate ? "a freshly generated store" : g_path.c_str());
    return true;
}

bool RewriteDf19Token(std::vector<std::uint8_t>& token)
{
    const std::lock_guard<std::mutex> hold(g_lock);
    // The token ends with two raw marker bytes. The first one moves between
    // builds (0x5B in the reference capture, 0x5E on the live client of the
    // 08.12 dump), the second stays small, so a window plus the forty hex
    // characters in front identify it without pinning one build.
    const bool marked = token.size() == 50 && token[48] >= 0x55 && token[48] <= 0x65;
    if (!g_initialized || !marked || token[49] > 0x10)
        return false;

    const auto isHex = [](std::uint8_t value)
    {
        return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f')
            || (value >= 'A' && value <= 'F');
    };
    if (!std::all_of(token.begin() + 8, token.begin() + 48, isHex))
        return false;

    // The greeting must carry the hash that 0x04 will send, not a fresh one:
    // the server compares the two, so the derivation is shared.
    const std::string hwid = HwidFromStoreLocked();
    if (hwid.size() != 40)
    {
        Core::Console::Log("[spoof] greeting token skipped: hardware id is not ready");
        return false;
    }
    if (std::equal(hwid.begin(), hwid.end(), token.begin() + 8))
        return false;

    const std::string before(reinterpret_cast<const char*>(token.data()), token.size());
    Core::Console::Log("[SEND ORIGINAL] greeting token, 50 bytes, hardware id at offset 8,"
                       " markers %02X %02X", token[48], token[49]);
    Core::Console::Log("[SEND ORIGINAL]    hex   : %s", HexOf(before).c_str());
    Core::Console::Log("[SEND ORIGINAL]    ascii : %s", AsciiOf(before).c_str());

    std::memcpy(token.data() + 8, hwid.data(), hwid.size());

    const std::string after(reinterpret_cast<const char*>(token.data()), token.size());
    Core::Console::Log("[SEND REPLACEMENT] greeting token, 50 bytes, hardware id replaced");
    Core::Console::Log("[SEND REPLACEMENT]    hex   : %s", HexOf(after).c_str());
    Core::Console::Log("[SEND REPLACEMENT]    ascii : %s", AsciiOf(after).c_str());
    ++g_replacements;
    return true;
}

} // namespace Net::Spoof

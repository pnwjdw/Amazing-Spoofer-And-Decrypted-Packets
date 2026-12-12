#include "net/session.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "core/console.h"
#include "core/pattern.h"
#include "crypto/aes.h"
#include "crypto/sha256.h"
#include "net/candidates.h"

namespace Net::Session {
namespace {

constexpr std::size_t kScanRange = 0x2000;
constexpr std::size_t kHeadRange = 0x200;
constexpr std::size_t kPointeeRange = 0x600;
constexpr std::uint32_t kMaxPlausibleSequence = 0x02000000;

constexpr std::size_t kKeyOffset = 0xF6;

constexpr std::size_t kReadyDelta = 0x10;
constexpr std::size_t kTickDelta = 0x12;
constexpr std::uint8_t kReadyValue = 1;

struct Candidate
{
    std::uintptr_t base;
    std::uintptr_t object;
    std::size_t offset;
};

using CandidateObject = Candidates::Object;

CRITICAL_SECTION g_lock;
bool g_lockReady = false;
std::vector<CandidateObject> g_objects;
std::vector<Candidate> g_candidates;
std::vector<std::uint8_t> g_lastFrame;
bool g_hasLastFrame = false;

std::uint8_t g_key[16] = {};
std::uintptr_t g_keyBase = 0;
std::uintptr_t g_object = 0;
std::size_t g_offset = 0;
bool g_locked = false;
unsigned g_scans = 0;
unsigned g_dumps = 0;
unsigned g_rotations = 0;

std::uint32_t g_stamp = 0;
bool g_stampKnown = false;
unsigned g_stampChanges = 0;

void InitLock()
{
    if (!g_lockReady)
    {
        InitializeCriticalSection(&g_lock);
        g_lockReady = true;
    }
}

std::uint32_t GuardValue(std::uintptr_t guard)
{
    std::uint32_t value = 0;
    if (!Core::Pattern::ReadBytes(guard, &value, sizeof(value)))
        return 0;
    return value;
}

bool LiveObject(const CandidateObject& entry)
{
    return entry.guard == 0 || GuardValue(entry.guard) != 0xFFFFFFFF;
}

bool ClassShaped(const CandidateObject& entry)
{
    return Candidates::Shaped(entry.object, Core::Pattern::ReadBytes);
}

constexpr unsigned kMinDistinctKeyBytes = 10;

bool KeyPlausible(const std::uint8_t key[16])
{
    bool seen[256] = {};
    unsigned distinct = 0;
    for (int i = 0; i < 16; ++i)
    {
        if (!seen[key[i]])
        {
            seen[key[i]] = true;
            ++distinct;
        }
    }
    return distinct >= kMinDistinctKeyBytes;
}

bool KeyReady(const CandidateObject& entry, std::size_t keyOffset = kKeyOffset)
{
    std::uint8_t ready = 0;
    return Core::Pattern::ReadBytes(entry.object + keyOffset + kReadyDelta, &ready, sizeof(ready))
        && ready == kReadyValue;
}

bool KeyMatches(const std::uint8_t key[16], const std::uint8_t* iv,
                const std::uint8_t* cipher)
{
    const Crypto::Aes aes(key, 16);
    std::uint8_t block[16];
    aes.DecryptBlock(cipher, block);

    std::uint8_t plain[16];
    for (int i = 0; i < 16; ++i)
        plain[i] = static_cast<std::uint8_t>(block[i] ^ iv[i]);

    if (plain[4] != 0xDF && plain[4] != 0xFC && plain[4] != 0xD2)
        return false;
    const std::uint32_t sequence = std::uint32_t(plain[0]) | std::uint32_t(plain[1]) << 8
                                 | std::uint32_t(plain[2]) << 16 | std::uint32_t(plain[3]) << 24;
    return sequence < kMaxPlausibleSequence;
}

bool WindowMatches(std::uintptr_t base, std::size_t offset,
                   const std::uint8_t* iv, const std::uint8_t* cipher)
{
    std::uint8_t key[16];
    return Core::Pattern::ReadBytes(base + offset, key, sizeof(key))
        && KeyMatches(key, iv, cipher);
}

constexpr std::uint32_t kFullNonceSweep = 0x10000;
constexpr std::uint32_t kNonceWindow = 256;
bool g_nonceKnown = false;
std::uint32_t g_nonceHit = 0;

bool OutgoingMatchesAt(const std::uint8_t key[16], const std::uint8_t* iv,
                       const std::uint8_t* cipher, std::uint32_t nonce)
{
    const std::uint8_t raw[4] = {
        static_cast<std::uint8_t>(nonce), static_cast<std::uint8_t>(nonce >> 8),
        static_cast<std::uint8_t>(nonce >> 16), static_cast<std::uint8_t>(nonce >> 24),
    };
    std::uint8_t derived[32];
    Crypto::HmacSha256(key, 16, raw, sizeof(raw), derived);

    const Crypto::Aes aes(derived, 32);
    std::uint8_t block[16];
    std::uint8_t plain[16];
    aes.DecryptBlock(cipher, block);
    for (int i = 0; i < 16; ++i)
        plain[i] = static_cast<std::uint8_t>(block[i] ^ iv[i]);

    const std::uint32_t back = std::uint32_t(plain[0]) | std::uint32_t(plain[1]) << 8
                             | std::uint32_t(plain[2]) << 16 | std::uint32_t(plain[3]) << 24;

    const std::uint8_t id = plain[4];
    return back == nonce && (id == 0xDF || id == 0xFC || id == 0xD2 || (id >= 1 && id <= 16));
}

bool OutgoingMatches(const std::uint8_t key[16], const std::uint8_t* iv,
                     const std::uint8_t* cipher, std::uint32_t& nonce)
{
    const bool narrow = g_nonceKnown && g_nonceHit > kNonceWindow;
    const std::uint32_t first = narrow ? g_nonceHit - kNonceWindow : 0;
    const std::uint32_t span = g_nonceKnown ? kNonceWindow * 2 : kFullNonceSweep;

    for (std::uint32_t step = 0; step < span; ++step)
    {
        if (OutgoingMatchesAt(key, iv, cipher, first + step))
        {
            nonce = first + step;
            return true;
        }
    }
    return false;
}

void ScanOutgoing(const std::uint8_t* iv, const std::uint8_t* cipher,
                  std::uint32_t& matched)
{
    for (const CandidateObject& entry : g_objects)
    {
        if (!LiveObject(entry))
            continue;
        std::uint8_t key[16];
        if (!Core::Pattern::ReadBytes(entry.object + kKeyOffset, key, sizeof(key))
            || !KeyPlausible(key))
            continue;
        if (OutgoingMatches(key, iv, cipher, matched))
            g_candidates.push_back({entry.object, entry.object, kKeyOffset});
    }
}

void ScanKeyField(const std::uint8_t* iv, const std::uint8_t* cipher)
{
    for (const CandidateObject& entry : g_objects)
    {
        if (!LiveObject(entry))
            continue;
        std::uint8_t key[16];
        if (!Core::Pattern::ReadBytes(entry.object + kKeyOffset, key, sizeof(key))
            || !KeyPlausible(key))
            continue;
        if (KeyMatches(key, iv, cipher))
            g_candidates.push_back({entry.object, entry.object, kKeyOffset});
    }
}

bool HasKeyBlock(const CandidateObject& entry)
{
    std::uint8_t head[0x200];
    if (!Core::Pattern::ReadBytes(entry.object, head, sizeof(head)))
        return false;
    for (std::size_t at = 0x20; at + 16 <= sizeof(head); ++at)
    {
        std::uint8_t key[16];
        std::memcpy(key, head + at, sizeof(key));
        if (KeyPlausible(key))
            return true;
    }
    return false;
}

void ScanInline(const std::uint8_t* iv, const std::uint8_t* cipher)
{
    std::vector<std::uint8_t> window(kScanRange + 16);
    for (int pass = 0; pass < 2 && g_candidates.empty(); ++pass)
    {
        for (const CandidateObject& entry : g_objects)
        {
            if (!LiveObject(entry) || ClassShaped(entry) != (pass == 0))
                continue;
            if (!HasKeyBlock(entry))
                continue;

            std::size_t span = window.size();
            if (!Core::Pattern::ReadBytes(entry.object, window.data(), span))
            {
                span = 0x100;
                if (!Core::Pattern::ReadBytes(entry.object, window.data(), span))
                    continue;
            }
            for (std::size_t offset = 0; offset + 16 <= span; ++offset)
            {
                if (KeyMatches(window.data() + offset, iv, cipher))
                    g_candidates.push_back({entry.object, entry.object, offset});
            }
        }
    }
}

void ScanPointers(const std::uint8_t* iv, const std::uint8_t* cipher)
{
    std::uint8_t head[kHeadRange];
    std::vector<std::uint8_t> buffer(kPointeeRange);

    for (const CandidateObject& entry : g_objects)
    {
        if (!LiveObject(entry))
            continue;
        if (!Core::Pattern::ReadBytes(entry.object, head, sizeof(head)))
            continue;

        for (std::size_t at = 0; at + 4 <= sizeof(head); at += 4)
        {
            std::uint32_t pointer = std::uint32_t(head[at]) | std::uint32_t(head[at + 1]) << 8
                                  | std::uint32_t(head[at + 2]) << 16
                                  | std::uint32_t(head[at + 3]) << 24;
            if (pointer < 0x10000 || pointer >= 0x7FFF0000)
                continue;
            std::size_t span = kPointeeRange;
            if (!Core::Pattern::ReadBytes(pointer, buffer.data(), span))
            {
                span = 0x40;
                if (!Core::Pattern::ReadBytes(pointer, buffer.data(), span))
                    continue;
            }

            for (std::size_t offset = 0; offset + 16 <= span; ++offset)
            {
                if (KeyMatches(buffer.data() + offset, iv, cipher))
                    g_candidates.push_back({pointer, entry.object, offset});
            }
        }
    }
}

void ScanPackedLimbs(const std::uint8_t* iv, const std::uint8_t* cipher)
{
    std::uint8_t head[kHeadRange];
    for (const CandidateObject& entry : g_objects)
    {
        if (!LiveObject(entry))
            continue;
        if (!Core::Pattern::ReadBytes(entry.object, head, sizeof(head)))
            continue;

        for (std::size_t at = 0; at + 64 <= sizeof(head); at += 4)
        {
            std::uint8_t key[16];
            for (int i = 0; i < 16; ++i)
                key[i] = head[at + i * 4];
            if (KeyMatches(key, iv, cipher))
                g_candidates.push_back({entry.object, entry.object, at});
        }
    }
}

void DumpHeads()
{
    if (g_dumps >= 2)
        return;
    ++g_dumps;

    static const char* digits = "0123456789ABCDEF";
    std::uint8_t head[0x60];
    unsigned shown = 0;
    for (const CandidateObject& entry : g_objects)
    {
        if (!LiveObject(entry) || shown >= 8)
            continue;
        if (!Core::Pattern::ReadBytes(entry.object, head, sizeof(head)))
            continue;
        ++shown;

        char hex[sizeof(head) * 3 + 8];
        char* out = hex;
        for (std::size_t i = 0; i < sizeof(head); ++i)
        {
            *out++ = digits[head[i] >> 4];
            *out++ = digits[head[i] & 0x0F];
            *out++ = ' ';
        }
        *out = '\0';
        Core::Console::Log("[session] object %08X head: %s",
                           static_cast<unsigned>(entry.object), hex);
    }
}

bool Lock(const Candidate& found, bool incoming, std::uint32_t nonce)
{
    if (!Core::Pattern::ReadBytes(found.base + found.offset, g_key, sizeof(g_key))
        || !KeyPlausible(g_key))
        return false;
    g_keyBase = found.base;
    g_object = found.object;
    g_offset = found.offset;
    g_locked = true;
    g_candidates.clear();
    g_rotations = 0;
    g_stamp = 0;
    g_stampKnown = false;
    g_stampChanges = 0;

    char hex[48];
    for (int i = 0; i < 16; ++i)
        std::snprintf(hex + i * 2, sizeof(hex) - i * 2, "%02X", g_key[i]);
    Core::Console::Log("[session] key locked (%s): singleton %08X, buffer %08X, offset 0x%zX, key %s",
                       incoming ? "incoming frame"
                                : ("outgoing nonce " + std::to_string(nonce)).c_str(),
                       static_cast<unsigned>(found.object), static_cast<unsigned>(found.base),
                       found.offset, hex);
    return true;
}

void RefreshLocked(const std::uint8_t* iv, const std::uint8_t* cipher, bool incoming,
                   std::uint32_t& nonce)
{
    if (g_keyBase == 0 || g_keyBase != g_object)
        return;

    std::uint32_t stamp = 0;
    if (Core::Pattern::ReadBytes(g_keyBase + g_offset + kTickDelta, &stamp, sizeof(stamp)))
    {
        if (g_stampKnown && stamp != g_stamp)
            ++g_stampChanges;
        g_stamp = stamp;
        g_stampKnown = true;
    }

    std::uint8_t fresh[16];
    if (!Core::Pattern::ReadBytes(g_keyBase + g_offset, fresh, sizeof(fresh))
        || std::memcmp(fresh, g_key, sizeof(fresh)) == 0
        || !KeyPlausible(fresh))
        return;

    if (incoming)
    {
        if (!KeyMatches(fresh, iv, cipher))
        {

            static unsigned pending = 0;
            if (pending++ % 20 == 1)
                Core::Console::Log("[session] key field changed, waiting for a frame that proves it");
            return;
        }
    }
    else
    {
        std::uint32_t matched = 0;
        if (!OutgoingMatches(fresh, iv, cipher, matched))
            return;
        nonce = matched;
        g_nonceKnown = true;
        g_nonceHit = matched;
    }

    std::memcpy(g_key, fresh, sizeof(g_key));
    ++g_rotations;

    char hex[48];
    for (int i = 0; i < 16; ++i)
        std::snprintf(hex + i * 2, sizeof(hex) - i * 2, "%02X", g_key[i]);
    Core::Console::Log("[session] key rotated (%u), new key %s", g_rotations, hex);
}

Calibration OfferLocked(const std::uint8_t* frame, std::size_t size, bool incoming,
                        std::uint32_t& nonce)
{
    if (size < 34)
        return g_locked ? Calibration::Locked : Calibration::Pending;

    const std::uint8_t* iv = frame + 2;
    const std::uint8_t* cipher = frame + 18;
    if ((size - 18) / 16 < 1)
        return g_locked ? Calibration::Locked : Calibration::Pending;

    if (g_locked)
    {
        RefreshLocked(iv, cipher, incoming, nonce);
        return Calibration::Locked;
    }

    if (!incoming)
    {
        ++g_scans;
        g_candidates.clear();
        std::uint32_t matched = 0;
        ScanOutgoing(iv, cipher, matched);
        if (!g_candidates.empty())
        {
            g_nonceKnown = true;
            g_nonceHit = matched;
        }
        if (g_candidates.size() > 1)
            return Calibration::Refining;
        if (g_candidates.empty())
        {
            if (g_scans <= 3 || g_scans % 20 == 0)
                Core::Console::Log("[session] calibration from outgoing frame: no key fit");
            return Calibration::Pending;
        }
        if (!Lock(g_candidates.front(), false, matched))
            return Calibration::Pending;
        nonce = matched;
        return Calibration::Locked;
    }

    if (g_candidates.empty())
    {

        ++g_scans;
        ScanKeyField(iv, cipher);
        if (g_candidates.empty())
        {
            Core::Console::Log("[session] calibration scan %u: preferred key field 0x%zX did not"
                               " decrypt, falling back to the full object scan",
                               g_scans, kKeyOffset);
            ScanInline(iv, cipher);
            if (g_candidates.empty())
            {
                ScanPointers(iv, cipher);
                ScanPackedLimbs(iv, cipher);
            }
        }
        if (g_scans <= 3 || (g_scans % 6 == 0 && g_candidates.empty()))
            Core::Console::Log("[session] calibration scan %u: %u object(s), %u candidate(s)",
                               g_scans, static_cast<unsigned>(g_objects.size()),
                               static_cast<unsigned>(g_candidates.size()));
        if (g_candidates.empty())
            DumpHeads();
    }
    else
    {
        std::vector<Candidate> alive;
        for (const Candidate& candidate : g_candidates)
        {
            if (!WindowMatches(candidate.base, candidate.offset, iv, cipher))
                continue;

            if (candidate.base == candidate.object && candidate.offset == kKeyOffset)
            {
                std::uint8_t key[16];
                if (Core::Pattern::ReadBytes(candidate.base + candidate.offset, key, sizeof(key))
                    && !KeyPlausible(key))
                    continue;
            }
            alive.push_back(candidate);
        }
        g_candidates.swap(alive);
    }

    if (g_candidates.empty())
        return Calibration::Pending;
    if (g_candidates.size() > 1)
        return Calibration::Refining;

    return Lock(g_candidates.front(), true, 0) ? Calibration::Locked : Calibration::Pending;
}

}

bool ResolveGlobal()
{
    InitLock();
    EnterCriticalSection(&g_lock);

    if (!g_objects.empty())
    {
        LeaveCriticalSection(&g_lock);
        return true;
    }

    static unsigned attempts = 0;
    ++attempts;

    const HMODULE image = GetModuleHandleA("aggmain.asi");
    if (image == nullptr)
    {
        if (attempts % 20 == 1)
            Core::Console::Log("[session] aggmain.asi is not loaded yet");
        LeaveCriticalSection(&g_lock);
        return false;
    }

    Core::Pattern::Region text{};
    Core::Pattern::Region data{};
    if (!Core::Pattern::FindSection("aggmain.asi", ".text", text)
        || !Core::Pattern::FindSection("aggmain.asi", ".data", data))
    {
        if (attempts % 20 == 1)
            Core::Console::Log("[session] aggmain.asi is loaded, but .text / .data is not readable yet");
        LeaveCriticalSection(&g_lock);
        return false;
    }

    Candidates::Report report;
    const std::size_t found = Candidates::Collect(
        reinterpret_cast<std::uintptr_t>(image), text.base, text.size, data.base, data.size,
        Core::Pattern::ReadBytes, g_objects, report);
    if (found == 0)
    {
        if (attempts % 20 == 1)
            Core::Console::Log("[session] no candidate object yet (stub hits %u, shaped %u)",
                               static_cast<unsigned>(report.stubHits),
                               static_cast<unsigned>(report.shaped));
        LeaveCriticalSection(&g_lock);
        return false;
    }

    const std::string shaped = ShapedSummary();
    Core::Console::Log("[session] %u candidate object(s) located via %s"
                       " (stub hits %u), first at %08X, class shaped: %s",
                       static_cast<unsigned>(g_objects.size()), report.source,
                       static_cast<unsigned>(report.stubHits),
                       static_cast<unsigned>(g_objects.front().object), shaped.c_str());
    LeaveCriticalSection(&g_lock);
    return true;
}

bool Constructed()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const bool ok = !g_objects.empty();
    LeaveCriticalSection(&g_lock);
    return ok;
}

Calibration OfferIncomingFrame(const std::uint8_t* frame, std::size_t size)
{
    InitLock();
    EnterCriticalSection(&g_lock);
    g_lastFrame.assign(frame, frame + size);
    g_hasLastFrame = true;
    std::uint32_t nonce = 0;
    const Calibration result = OfferLocked(frame, size, true, nonce);
    LeaveCriticalSection(&g_lock);
    return result;
}

Calibration OfferOutgoingFrame(const std::uint8_t* frame, std::size_t size,
                               std::uint32_t& nonce)
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const Calibration result = OfferLocked(frame, size, false, nonce);
    LeaveCriticalSection(&g_lock);
    return result;
}

Calibration RetryCalibration()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    Calibration result = Calibration::Pending;
    if (g_hasLastFrame)
    {
        std::uint32_t nonce = 0;
        result = OfferLocked(g_lastFrame.data(), g_lastFrame.size(), true, nonce);
    }
    LeaveCriticalSection(&g_lock);
    return result;
}

bool Locked()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const bool locked = g_locked;
    LeaveCriticalSection(&g_lock);
    return locked;
}

void Invalidate()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    if (g_locked)
    {
        g_locked = false;
        g_keyBase = 0;
        g_object = 0;
        g_candidates.clear();

        g_nonceKnown = false;
        Core::Console::Log("[session] key invalidated, waiting for a new frame to re-calibrate");
    }
    LeaveCriticalSection(&g_lock);
}

void Key(std::uint8_t out[16])
{
    InitLock();
    EnterCriticalSection(&g_lock);
    for (int i = 0; i < 16; ++i)
        out[i] = g_key[i];
    LeaveCriticalSection(&g_lock);
}

std::uintptr_t KeyBase()
{
    return g_keyBase;
}

std::size_t KeyOffset()
{
    return g_offset;
}

std::size_t KeyFieldOffset()
{
    return kKeyOffset;
}

std::size_t SlotCount()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const std::size_t count = g_objects.size();
    LeaveCriticalSection(&g_lock);
    return count;
}

std::size_t SingletonCount()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    std::size_t count = 0;
    for (const CandidateObject& entry : g_objects)
    {
        const std::uint32_t guard = GuardValue(entry.guard);
        count += (guard != 0 && guard != 0xFFFFFFFF) ? 1 : 0;
    }
    LeaveCriticalSection(&g_lock);
    return count;
}

std::size_t CandidateCount()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const std::size_t count = g_candidates.size();
    LeaveCriticalSection(&g_lock);
    return count;
}

unsigned Rotations()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const unsigned count = g_rotations;
    LeaveCriticalSection(&g_lock);
    return count;
}

long long RekeyTickAge()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const std::uintptr_t base = g_keyBase;
    const std::uintptr_t object = g_object;
    const std::size_t offset = g_offset;
    LeaveCriticalSection(&g_lock);

    if (base == 0 || base != object)
        return -1;

    std::uint32_t stamp = 0;
    if (!Core::Pattern::ReadBytes(base + offset + kTickDelta, &stamp, sizeof(stamp)))
        return -1;
    return static_cast<long long>(static_cast<std::uint32_t>(GetTickCount()) - stamp);
}

unsigned RekeyStampChanges()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const unsigned count = g_stampChanges;
    LeaveCriticalSection(&g_lock);
    return count;
}

std::size_t ShapedCount()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    std::size_t count = 0;
    for (const CandidateObject& entry : g_objects)
    {
        if (GuardValue(entry.guard) != 0xFFFFFFFF && ClassShaped(entry))
            ++count;
    }
    LeaveCriticalSection(&g_lock);
    return count;
}

std::string ShapedSummary()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    std::string out;
    unsigned shown = 0;
    for (const CandidateObject& entry : g_objects)
    {
        if (shown >= 3)
            break;
        if (GuardValue(entry.guard) == 0xFFFFFFFF || !ClassShaped(entry))
            continue;
        ++shown;

        std::uint8_t head[0x108 - 0xF6 + 1];
        if (!Core::Pattern::ReadBytes(entry.object + kKeyOffset, head, sizeof(head)))
            continue;
        char hex[40];
        for (std::size_t i = 0; i < 16; ++i)
            std::snprintf(hex + i * 2, sizeof(hex) - i * 2, "%02X", head[i]);
        char part[96];
        std::snprintf(part, sizeof(part), "%s%08X(ready=%u key=%s)",
                      out.empty() ? "" : " ", static_cast<unsigned>(entry.object),
                      static_cast<unsigned>(head[kReadyDelta]), hex);
        out += part;
    }
    LeaveCriticalSection(&g_lock);
    return out.empty() ? "-" : out;
}

}

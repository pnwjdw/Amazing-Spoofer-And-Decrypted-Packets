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

// The singleton is a static .data object, so its direct fields are covered
// by the inline window. Buffers reachable through pointer members (the
// key material may live behind one) get their own, much smaller window.
constexpr std::size_t kScanRange = 0x2000;
constexpr std::size_t kHeadRange = 0x200;
constexpr std::size_t kPointeeRange = 0x600;
constexpr std::uint32_t kMaxPlausibleSequence = 0x02000000;

// The session key is a plain 16 byte AES-128 key inside the object. Its
// position is fixed by the class layout: right after the CEF/sigslot state
// and in front of the "key ready" byte. A rebuild may move it, so the offset
// is only the preferred probe; the full object scan below finds it wherever
// it went and the lock remembers the real offset.
constexpr std::size_t kKeyOffset = 0xF6;

// Distances behind the key that belong to the same layout: the ready byte and
// the rekey stamp. Both are derived from the offset that actually worked, so
// they follow the key when a rebuild shifts the class.
constexpr std::size_t kReadyDelta = 0x10;
constexpr std::size_t kTickDelta = 0x12;
constexpr std::uint8_t kReadyValue = 1;

struct Candidate
{
    std::uintptr_t base; // buffer the key bytes were found in
    std::uintptr_t object;
    std::size_t offset;
};

// Address plus optional init marker. The marker is not a pointer: it is -1
// while the constructor runs. Zero means "not known", which the shape and
// data scans cannot provide and which simply skips the live check.
using CandidateObject = Candidates::Object;

CRITICAL_SECTION g_lock; // guards everything below
bool g_lockReady = false;
std::vector<CandidateObject> g_objects;
std::vector<Candidate> g_candidates;
std::vector<std::uint8_t> g_lastFrame; // last incoming frame, for retries
bool g_hasLastFrame = false;

std::uint8_t g_key[16] = {};
std::uintptr_t g_keyBase = 0;
std::uintptr_t g_object = 0;
std::size_t g_offset = 0;
bool g_locked = false;
unsigned g_scans = 0;
unsigned g_dumps = 0;
unsigned g_rotations = 0;

// Observation of the object's own rekey stamp. Without writing anything this
// tells whether the "25 s since the last operation" check can ever come due.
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

// Reads the init guard of one candidate object. The guard holds -1 while
// the constructor runs; anything else (including the epoch values of the
// thread safe init machinery) means the object may hold real data. 0 means
// unreadable.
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

// A generated AES-128 key never repeats a byte often. Requiring a decent
// number of distinct values keeps the probe away from zero fills, pointer
// dwords and ASCII text that happen to decrypt one block by chance.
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

// Decrypts the first cipher block with a key candidate and checks the
// plaintext shape: a small little endian sequence followed by an envelope
// byte of 0xDF (DF envelope), 0xFC (client CEF) or 0xD2 (server CEF).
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

// The outgoing frame proves a key the same way, only through the derived
// AES-256: HMAC-SHA256(key, nonce) and a first block that must carry that
// nonce and an envelope id. The nonce is a per session counter, so a frame is
// swept over the whole 16 bit range until one matches; the logger can be
// injected at any point of a session and its first frames can arrive before
// the key is written. After a match only a window around that counter is
// walked, which keeps the send path cheap.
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
    // An envelope id, or a heartbeat whose payload is only the 4 byte counter
    // and therefore padded right there.
    const std::uint8_t id = plain[4];
    return back == nonce && (id == 0xDF || id == 0xFC || id == 0xD2 || (id >= 1 && id <= 16));
}

// Finds the counter of a frame, narrow around the last proven one or wide
// while none is known. Returns false when the key does not fit the frame.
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

// Calibration from an outgoing frame: every object with a key-shaped field is
// tried against the frame. This is what lets the logger lock in a session
// where the client only sends and the server stays quiet. The class shape is
// not required here, so a rebuild that moves the members cannot starve it.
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

// Primary probe: the preferred key field of every object. Normally exactly
// one object is the live singleton, so this locks on the first frame without
// touching the rest of the layout. Byte distribution rejects impostors before
// a single AES block is computed; the shape and ready byte only rank, they no
// longer gate, because both move when the class layout grows.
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

// The object itself is a plain static, so every 16 byte window up to
// kScanRange is a candidate. This covers an inline key at whatever depth a
// rebuild moved it to. To keep a fallback cheap on images where the class
// fingerprint is common, an object is only walked when some 16 byte block in
// its head already looks like a key; class shaped objects go first.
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

// Pointer members of the object are followed when the inline pass found
// nothing: the key material may sit in a heap buffer (vector, string, list
// node). Every readable dword in the object head is treated as a buffer.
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

// Last resort: a big integer limb array stores one byte per 32 bit limb.
// Packs every 16 consecutive limb low bytes and tries them as a key.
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

// Compact hex head of an object, printed only while the calibration is
// stuck, so a failing run still shows where the key material sits.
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

// Picks up an in place rotation of the key field, at whatever offset the
// lock settled on. Incoming frames prove the fresh bytes cryptographically.
// An outgoing frame is encrypted with a derived AES-256 over a nonce, so a
// fresh field is accepted only when it decrypts the very frame being handled;
// the ready byte alone is not trusted, because it may sit somewhere else
// after a rebuild.
void RefreshLocked(const std::uint8_t* iv, const std::uint8_t* cipher, bool incoming,
                   std::uint32_t& nonce)
{
    if (g_keyBase == 0 || g_keyBase != g_object)
        return;

    // Frames are exactly the moments the stamp can be compared, so note every
    // change here. The value speaks only for the locked field, same as
    // RekeyTickAge.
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
            // The rekey path writes the field before the new key is live (and
            // the ready byte may already read 1), so a changed field without a
            // proof is a normal intermediate state, not an error.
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

// Runs one calibration step for a frame, holding the lock. An incoming frame
// probes the fixed key field first and only then the whole object and its
// buffers; an outgoing frame probes the key field through the derived AES-256
// over a small nonce window. While locked, the key field is re-read on every
// frame so a rotation is picked up before a single packet is lost.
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
        // Fresh scan. Objects with a running constructor (-1 guard) are
        // skipped: their fields are half written.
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
            // A direct field hit must still pass the ready gate and still be
            // plausible; the key is replaced later, the flag is not.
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

} // namespace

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
        // The counter position of the last calibration is not trustworthy
        // after a failure streak; the next outgoing frame sweeps wide again.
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

// The rekey stamp age: how long the object's own 25 s expiry check would have
// been waiting. Read from the locked object only, so the value speaks about the
// object that actually encrypts. A jump on its own is the rotation proof.
long long RekeyTickAge()
{
    InitLock();
    EnterCriticalSection(&g_lock);
    const std::uintptr_t base = g_keyBase;
    const std::uintptr_t object = g_object;
    const std::size_t offset = g_offset;
    LeaveCriticalSection(&g_lock);
    // The stamp is only meaningful when the lock came from an inline field of
    // the object; a fallback candidate may sit in a pointee buffer.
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

// One line per class shaped object with its ready byte and key field, so a
// run that never receives an encrypted frame still shows the real object and
// the bytes the logger would use.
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

} // namespace Net::Session

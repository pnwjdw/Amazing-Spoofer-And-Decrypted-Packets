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

namespace Net::Session {
namespace {

// The lazy init stub of every magic static in aggmain.asi: SEH frame
// teardown, a "cmp [guard], -1" check and the constructor call on the fixed
// object address. The stub shape is identical for every magic static of the
// image, so the matches include all of them and the surrounding scanning
// below is harmless. Both absolute addresses are extracted read only, the
// getter itself is never invoked.
constexpr char kGetterPattern[] =
    "8B 4D ?? 64 89 0D 00 00 00 00 59 8B E5 5D C3 "
    "68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 "
    "83 3D ?? ?? ?? ?? FF 75 ?? "
    "B9 ?? ?? ?? ?? "
    "C7 45 FC 00 00 00 00 "
    "E8 ?? ?? ?? ?? "
    "68 ?? ?? ?? ?? "
    "E8 ?? ?? ?? ?? "
    "68 ?? ?? ?? ?? "
    "E8 ?? ?? ?? ?? "
    "83 C4 08";

// Offsets inside the pattern match: the guard operand of
// "83 3D <abs32> FF 75" and the object operand of "B9 <imm32>".
constexpr std::size_t kGuardOperand = 30;
constexpr std::size_t kObjectOperand = 38;

// The singleton is a static .data object, so its direct fields are covered
// by the inline window. Buffers reachable through pointer members (the
// key material may live behind one) get their own, much smaller window.
constexpr std::size_t kScanRange = 0x2000;
constexpr std::size_t kHeadRange = 0x200;
constexpr std::size_t kPointeeRange = 0x600;
constexpr std::uint32_t kMaxPlausibleSequence = 0x02000000;

// The session key is a plain 16 byte AES-128 key inside the object. Its
// position is fixed by the class layout: right after the CEF/sigslot state
// and in front of the "key ready" byte. The static initialiser leaves the
// field alone, only the key rotation writes it, so it holds random bytes
// from the first derivation on.
constexpr std::size_t kKeyOffset = 0xF6;

// The byte right behind the key. The constructor clears it, the rotation
// sets it to 1 while a key is in use, and the 25 s expiry timer keys off it
// ("cmp byte [obj+0x106], 0" / "cmp ticks - [obj+0x108], 0x61A8"). It is a
// free, very selective discriminator against the other magic statics.
constexpr std::size_t kReadyOffset = 0x106;
constexpr std::uint8_t kReadyValue = 1;

// The stamp the same expiry check compares against the current tick. Kept
// read only, purely for the status monitor.
constexpr std::size_t kTickOffset = 0x108;

// Cheap read only fingerprint of the class, used to keep the key field probe
// away from the other magic statics of the image: float 1.0 in front, the
// two sigslot size constants behind it. Full match still requires a frame.
constexpr std::uint32_t kClassLead = 0x3F800000;
constexpr std::uint32_t kClassSpan = 7;
constexpr std::uint32_t kClassCount = 8;

struct Candidate
{
    std::uintptr_t base; // buffer the key bytes were found in
    std::uintptr_t object;
    std::size_t offset;
};

struct CandidateObject
{
    std::uintptr_t object;
    std::uintptr_t guard; // init marker, not a pointer
};

CRITICAL_SECTION g_lock; // guards everything below
bool g_lockReady = false;
std::vector<CandidateObject> g_objects;
std::vector<Candidate> g_candidates;
std::vector<std::uint8_t> g_lastFrame; // last incoming frame, for retries
bool g_hasLastFrame = false;

std::uint8_t g_key[16] = {};
std::uintptr_t g_keyBase = 0;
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
    return GuardValue(entry.guard) != 0xFFFFFFFF;
}

bool ClassShaped(const CandidateObject& entry)
{
    std::uint32_t lead = 0;
    std::uint32_t span = 0;
    std::uint32_t count = 0;
    return Core::Pattern::ReadBytes(entry.object, &lead, sizeof(lead))
        && Core::Pattern::ReadBytes(entry.object + 0x18, &span, sizeof(span))
        && Core::Pattern::ReadBytes(entry.object + 0x1C, &count, sizeof(count))
        && lead == kClassLead && span == kClassSpan && count == kClassCount;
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

bool KeyReady(const CandidateObject& entry)
{
    std::uint8_t ready = 0;
    return Core::Pattern::ReadBytes(entry.object + kReadyOffset, &ready, sizeof(ready))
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

// Calibration from an outgoing frame: the key field of every shaped, ready
// object is tried against the frame. This is what lets the logger lock in a
// session where the client only sends and the server stays quiet.
void ScanOutgoing(const std::uint8_t* iv, const std::uint8_t* cipher,
                  std::uint32_t& matched)
{
    for (const CandidateObject& entry : g_objects)
    {
        if (!LiveObject(entry) || !ClassShaped(entry) || !KeyReady(entry))
            continue;
        std::uint8_t key[16];
        if (!Core::Pattern::ReadBytes(entry.object + kKeyOffset, key, sizeof(key))
            || !KeyPlausible(key))
            continue;
        if (OutgoingMatches(key, iv, cipher, matched))
            g_candidates.push_back({entry.object, entry.object, kKeyOffset});
    }
}

// Primary probe: the fixed key field of every class shaped object. Normally
// exactly one object is the live singleton, so this locks on the first frame
// without touching the rest of the layout. The ready byte and the byte
// distribution reject impostors before a single AES block is computed.
void ScanKeyField(const std::uint8_t* iv, const std::uint8_t* cipher)
{
    for (const CandidateObject& entry : g_objects)
    {
        if (!LiveObject(entry) || !ClassShaped(entry) || !KeyReady(entry))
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
// kScanRange is a candidate. This covers an inline key at any layout depth.
void ScanInline(const std::uint8_t* iv, const std::uint8_t* cipher)
{
    for (const CandidateObject& entry : g_objects)
    {
        if (!LiveObject(entry))
            continue;
        for (std::size_t offset = 0; offset < kScanRange; ++offset)
        {
            if (WindowMatches(entry.object, offset, iv, cipher))
                g_candidates.push_back({entry.object, entry.object, offset});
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

// Picks up an in place rotation of the key field. Incoming frames can prove
// the fresh bytes cryptographically; an outgoing frame is encrypted with a
// derived key, so there the ready flag of the rotation path is the gate.
void RefreshLocked(const std::uint8_t* iv, const std::uint8_t* cipher, bool incoming)
{
    if (g_keyBase == 0 || g_offset != kKeyOffset)
        return;

    // Frames are exactly the moments the stamp can be compared, so note every
    // change here. The value speaks only for the fixed field of the locked
    // object, same as RekeyTickAge.
    std::uint32_t stamp = 0;
    if (Core::Pattern::ReadBytes(g_keyBase + kTickOffset, &stamp, sizeof(stamp)))
    {
        if (g_stampKnown && stamp != g_stamp)
            ++g_stampChanges;
        g_stamp = stamp;
        g_stampKnown = true;
    }

    std::uint8_t fresh[16];
    if (!Core::Pattern::ReadBytes(g_keyBase + kKeyOffset, fresh, sizeof(fresh))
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
        std::uint8_t ready = 0;
        if (!Core::Pattern::ReadBytes(g_keyBase + kReadyOffset, &ready, sizeof(ready))
            || ready != kReadyValue)
            return;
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
        RefreshLocked(iv, cipher, incoming);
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
            Core::Console::Log("[session] calibration scan %u: key field 0x%zX did not decrypt,"
                               " falling back to the full object scan",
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

    Core::Pattern::Region text{};
    if (!Core::Pattern::FindSection("aggmain.asi", ".text", text))
    {
        if (attempts % 20 == 1)
            Core::Console::Log("[session] aggmain.asi is loaded, but its .text section is not readable yet");
        LeaveCriticalSection(&g_lock);
        return false;
    }

    std::vector<std::uintptr_t> matches = Core::Pattern::FindAll(text, kGetterPattern);
    if (matches.empty())
    {
        if (attempts % 20 == 1)
            Core::Console::Log("[session] packet_encryption getter pattern: no matches in .text yet");
        LeaveCriticalSection(&g_lock);
        return false;
    }

    for (const std::uintptr_t match : matches)
    {
        std::uint32_t guard = 0;
        std::uint32_t object = 0;
        if (!Core::Pattern::ReadBytes(match + kGuardOperand, &guard, sizeof(guard))
            || !Core::Pattern::ReadBytes(match + kObjectOperand, &object, sizeof(object)))
            continue;
        if (guard == 0 || object == 0)
            continue;

        bool seen = false;
        for (const CandidateObject& known : g_objects)
            seen = seen || known.object == object;
        if (!seen)
            g_objects.push_back({object, guard});
    }

    const bool ok = !g_objects.empty();
    if (ok)
    {
        const std::string shaped = ShapedSummary();
        Core::Console::Log("[session] %u magic static candidate object(s) located"
                           " (first at %08X), class shaped: %s",
                           static_cast<unsigned>(g_objects.size()),
                           static_cast<unsigned>(g_objects.front().object), shaped.c_str());
    }
    LeaveCriticalSection(&g_lock);
    return ok;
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
    const std::size_t offset = g_offset;
    LeaveCriticalSection(&g_lock);
    // The stamp is only meaningful when the lock came from the fixed key field
    // of the object; a fallback candidate may sit in a pointee buffer.
    if (base == 0 || offset != kKeyOffset)
        return -1;

    std::uint32_t stamp = 0;
    if (!Core::Pattern::ReadBytes(base + kTickOffset, &stamp, sizeof(stamp)))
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
                      static_cast<unsigned>(head[0x106 - 0xF6]), hex);
        out += part;
    }
    LeaveCriticalSection(&g_lock);
    return out.empty() ? "-" : out;
}

} // namespace Net::Session

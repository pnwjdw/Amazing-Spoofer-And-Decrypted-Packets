#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>

#include "core/console.h"
#include "core/pattern.h"
#include "crypto/aes.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "net/frame.h"
#include "net/msgpack.h"
#include "net/observer.h"
#include "net/session.h"
#include "spoof/spoof.h"

namespace {
namespace Test {

bool BlocksEqual(const std::uint8_t* a, const std::uint8_t* b, std::size_t size)
{
    for (std::size_t i = 0; i < size; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

bool Hex(const char* text, std::uint8_t* out, std::size_t size)
{
    for (std::size_t i = 0; i < size; ++i)
    {
        auto nibble = [](char c) -> int
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = nibble(text[i * 2]);
        const int lo = nibble(text[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool Aes128()
{
    // FIPS-197 appendix C.1.
    std::uint8_t key[16];
    std::uint8_t cipher[16];
    std::uint8_t expected[16];
    if (!Hex("000102030405060708090a0b0c0d0e0f", key, sizeof(key))
        || !Hex("69c4e0d86a7b0430d8cdb78070b4c55a", cipher, sizeof(cipher))
        || !Hex("00112233445566778899aabbccddeeff", expected, sizeof(expected)))
        return false;

    std::uint8_t plain[16];
    Crypto::Aes(key, 16).DecryptBlock(cipher, plain);
    return BlocksEqual(plain, expected, sizeof(plain));
}

bool Aes256()
{
    // FIPS-197 appendix C.3.
    std::uint8_t key[32];
    std::uint8_t cipher[16];
    std::uint8_t expected[16];
    if (!Hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, sizeof(key))
        || !Hex("8ea2b7ca516745bfeafc49904b496089", cipher, sizeof(cipher))
        || !Hex("00112233445566778899aabbccddeeff", expected, sizeof(expected)))
        return false;

    std::uint8_t plain[16];
    Crypto::Aes(key, 32).DecryptBlock(cipher, plain);
    return BlocksEqual(plain, expected, sizeof(plain));
}

bool Sha256()
{
    // "abc" per FIPS-180.
    std::uint8_t digest[32];
    std::uint8_t expected[32];
    Crypto::Sha256(reinterpret_cast<const std::uint8_t*>("abc"), 3, digest);
    if (!Hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
             expected, sizeof(expected)))
        return false;
    return BlocksEqual(digest, expected, sizeof(digest));
}

bool Sha1()
{
    // "abc" per FIPS-180; the 0x04 hardware hash depends on this primitive.
    std::uint8_t digest[20];
    std::uint8_t expected[20];
    Crypto::Sha1(reinterpret_cast<const std::uint8_t*>("abc"), 3, digest);
    if (!Hex("a9993e364706816aba3e25717850c26c9cd0d89d", expected, sizeof(expected)))
        return false;
    return BlocksEqual(digest, expected, sizeof(digest));
}

bool Hmac()
{
    // RFC 4231 test case 2.
    const char* key = "Jefe";
    const char* data = "what do ya want for nothing?";
    std::uint8_t digest[32];
    std::uint8_t expected[32];
    Crypto::HmacSha256(reinterpret_cast<const std::uint8_t*>(key), 4,
                       reinterpret_cast<const std::uint8_t*>(data), 28, digest);
    if (!Hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
             expected, sizeof(expected)))
        return false;
    return BlocksEqual(digest, expected, sizeof(digest));
}

bool PatternSmoke()
{
    // The matcher must resolve concrete nibbles and '??' wildcards; the
    // shape mirrors the real lazy init stub from aggmain.asi.
    static const std::uint8_t buffer[] = {
        0x90, 0x8B, 0x4D, 0xF4, 0x64, 0x89, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0x59, 0x8B, 0xE5, 0x5D, 0xC3, 0x68, 0xAA, 0xBB, 0xCC, 0xDD,
        0xE8, 0x01, 0x02, 0x03, 0x04, 0x83, 0xC4, 0x04,
        0x83, 0x3D, 0x55, 0x66, 0x77, 0x88, 0xFF, 0x75, 0x42,
        0xB9, 0x11, 0x22, 0x33, 0x44, 0xC7, 0x45, 0xFC, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0x0A, 0x0B, 0x0C, 0x0D, 0x68, 0x1A, 0x1B, 0x1C, 0x1D,
        0xE8, 0x2A, 0x2B, 0x2C, 0x2D, 0x68, 0x3A, 0x3B, 0x3C, 0x3D,
        0xE8, 0x4A, 0x4B, 0x4C, 0x4D, 0x83, 0xC4, 0x08,
    };
    static const char* pattern =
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

    Core::Pattern::Region region{reinterpret_cast<std::uintptr_t>(buffer), sizeof(buffer)};
    const std::uintptr_t found = Core::Pattern::Find(region, pattern);

    std::uint32_t slot = 0;
    const bool slotOk = found != 0
        && Core::Pattern::ReadBytes(found + 30, &slot, sizeof(slot)) && slot == 0x88776655;

    return Core::Pattern::Count(region, pattern) == 1
        && found == reinterpret_cast<std::uintptr_t>(buffer) + 1
        && slotOk
        && Core::Pattern::Count(region, "83 3D ?? ?? ?? ?? 00") == 0;
}

bool MsgPackSmoke()
{
    // Real cef_app_set_config payload from the session log; map keys and
    // values must stay separated, and trailing bytes must not leak in.
    static const std::uint8_t payload[] = {
        0x83, 0xA4, 'm', 'o', 'd', 'e', 0x01,
        0xAA, 's', 'e', 'a', 's', 'o', 'n', 'P', 'a', 's', 's', 0xFF,
        0xA5, 't', 'h', 'e', 'm', 'e', 0xA5, 'l', 'i', 'g', 'h', 't',
    };
    std::string json;
    if (!Net::MsgPack::Format(payload, sizeof(payload), json))
        return false;
    if (json != "{\"mode\": 1, \"seasonPass\": -1, \"theme\": \"light\"}")
        return false;

    // The game writes standard big endian msgpack, so wide numbers must not be
    // read with the little endian helpers used for its own envelopes. The
    // first value is the real "i" of a cef_view_sync frame, the other two are
    // exact floats for endianness of the bit pattern.
    static const std::uint8_t wide[] = {
        0x83, 0xA1, 'i', 0xCE, 0x00, 0x03, 0xA0, 0x46,
        0xA1, 'b', 0xCA, 0x3F, 0x80, 0x00, 0x00,
        0xA1, 'c', 0xCB, 0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    json.clear();
    if (!Net::MsgPack::Format(wide, sizeof(wide), json))
        return false;
    return json == "{\"i\": 237638, \"b\": 1, \"c\": 1.5}";
}

bool Inner4ESmoke()
{
    // Real DF 4E envelope from the send path of the session log: the header is
    // DF 4E | u32 plainLength | u32 cipherLength and the ciphertext starts at
    // the 11th byte (offset 10). A wrong offset or length makes this fail.
    static const std::uint8_t envelope[] = {
        0xDF, 0x4E, 0x6F, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00,
        0x54, 0xBB, 0x45, 0xA1, 0x9C, 0x8A, 0x8E, 0x90, 0x60, 0x3B, 0xCF, 0x41, 0x43, 0xFE, 0x5A, 0xF4,
        0xAF, 0xC2, 0xBF, 0x8E, 0xFA, 0xB1, 0x3B, 0x57, 0xA2, 0x70, 0x7C, 0x1F, 0x02, 0x8F, 0xE9, 0xF5,
        0x6C, 0x28, 0x58, 0x02, 0x3A, 0x7B, 0x4D, 0x19, 0x89, 0x2E, 0x04, 0xD9, 0xD1, 0xB4, 0x4D, 0x5A,
        0xBC, 0x57, 0x0C, 0x28, 0xC3, 0xA2, 0xBF, 0xD2, 0xB1, 0x0E, 0x69, 0xD6, 0x27, 0x6B, 0x52, 0xBA,
        0x84, 0x5D, 0x28, 0xC9, 0x8F, 0xE6, 0x37, 0x68, 0x3E, 0xCC, 0x37, 0x3E, 0xDA, 0xC0, 0x76, 0x39,
        0x01, 0xAE, 0x8C, 0xB5, 0x87, 0x6B, 0x2F, 0x27, 0x0F, 0xCD, 0x87, 0x1D, 0x1B, 0x18, 0x48, 0x2A,
        0x79, 0x4D, 0xF3, 0x59, 0x52, 0x20, 0xC8, 0xAD, 0x5D, 0x7C, 0x4C, 0x4F, 0xC9, 0x6B, 0x3B, 0x97,
    };
    static const std::uint8_t expect[] = {
        0x01, 0x10, 0x0F, 0x01, 0x01, 0x40, 0x00, 'F', '7', '2', 'D', '3', '7', '8', '2', '0',
        '1', 'C', '1', '9',
    };

    const Net::Frame::DecodedInner inner =
        Net::Frame::DecodeEnvelope(envelope, sizeof(envelope));
    return inner.decrypted && inner.payload.size() == 111
        && std::memcmp(inner.payload.data(), expect, sizeof(expect)) == 0;
}

bool Inner4EPadBlockSmoke()
{
    // Same envelope from the following second: plaintext 224 bytes fills its
    // last block, so PKCS#7 appends a whole 16 byte pad block (cipher 240).
    // A guard of "padding shorter than 16" wrongly drops this frame.
    static const std::uint8_t envelope[] = {
        0xDF, 0x4E, 0xE0, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00, 0x00,
        0x49, 0xBA, 0xA3, 0x76, 0xE4, 0xF2, 0x7A, 0x14, 0xF6, 0xA4, 0xB4, 0x23, 0x62, 0x3A, 0xCE, 0xF6,
        0x0C, 0x1E, 0xAE, 0xD8, 0x50, 0x94, 0x05, 0x2D, 0xBE, 0x3D, 0xC6, 0xFD, 0xF6, 0x69, 0x11, 0x76,
        0x47, 0x1F, 0x6D, 0xC1, 0x03, 0xB7, 0x8D, 0x36, 0x7A, 0x5F, 0xD6, 0xF7, 0x18, 0x8C, 0x77, 0xF0,
        0x92, 0x37, 0x91, 0x3E, 0xE3, 0x84, 0xAA, 0x0D, 0xA1, 0x7A, 0x1A, 0x8C, 0xD6, 0xAC, 0x08, 0x25,
        0xE4, 0x97, 0x78, 0xEF, 0x62, 0xA1, 0xAE, 0x84, 0x1C, 0xF4, 0x98, 0x85, 0x98, 0xE9, 0x14, 0x51,
        0xC6, 0x1A, 0x92, 0x79, 0x07, 0xA2, 0x95, 0x1E, 0xB2, 0xF6, 0x74, 0x90, 0x2F, 0x3F, 0xF7, 0xAB,
        0x56, 0xC0, 0x04, 0x84, 0x73, 0x01, 0x06, 0x82, 0xD9, 0x3D, 0xD6, 0x99, 0x4D, 0x63, 0x0A, 0xBE,
        0x5F, 0x60, 0x56, 0xF7, 0xB2, 0x07, 0x98, 0x7A, 0x2E, 0xE2, 0x64, 0x54, 0x7E, 0x2F, 0x3B, 0x29,
        0xB7, 0xEA, 0x53, 0x2E, 0x4C, 0x16, 0xEE, 0x3D, 0x60, 0x7A, 0x84, 0x18, 0x8B, 0xCB, 0x28, 0x89,
        0x65, 0x4B, 0xBA, 0xBB, 0x3D, 0x1A, 0x5C, 0x82, 0x3D, 0x67, 0x26, 0xA9, 0x4E, 0x61, 0x1D, 0xC8,
        0x99, 0x83, 0xA6, 0x3D, 0x89, 0xC0, 0x86, 0x7C, 0xCA, 0xBB, 0x00, 0x39, 0x80, 0x55, 0xF5, 0x62,
        0x4B, 0x86, 0xBC, 0x82, 0xC1, 0x7B, 0xBF, 0xF5, 0x09, 0xD6, 0x89, 0xE5, 0xFC, 0x17, 0x40, 0x36,
        0x4C, 0x82, 0xD4, 0xCE, 0x08, 0xC9, 0xF8, 0x21, 0x42, 0x11, 0x82, 0xD2, 0xAC, 0x99, 0xB6, 0x70,
        0x23, 0x7D, 0x06, 0x6A, 0x72, 0xAF, 0xCA, 0x9B, 0x46, 0x34, 0x3B, 0x7A, 0x92, 0x9C, 0xE9, 0x96,
        0xA8, 0x11, 0x9B, 0x6B, 0x1F, 0xA5, 0xD3, 0x3E, 0x19, 0xAA, 0x8A, 0x53, 0x3C, 0x80, 0xAA, 0xF1,
    };
    static const char expect[] = "DISPLAY\\XMI27B7\\5&31f48e9c&0&UID4352_0";

    const Net::Frame::DecodedInner inner =
        Net::Frame::DecodeEnvelope(envelope, sizeof(envelope));
    return inner.decrypted && inner.payload.size() == 224
        && std::memcmp(inner.payload.data() + 7, expect, sizeof(expect) - 1) == 0;
}

}

bool ReadHexValue(const std::string& text, const char* const names[], std::size_t nameCount,
                  std::uint8_t out[16])
{
    for (std::size_t index = 0; index < nameCount; ++index)
    {
        const char* name = names[index];
        const std::size_t at = text.find(name);
        if (at == std::string::npos)
            continue;
        const std::size_t value = at + std::strlen(name);
        if (text.size() - value < 32)
            continue;
        // 32 hex characters, possibly quoted.
        std::size_t start = value;
        while (start < text.size() && (text[start] == ' ' || text[start] == '=' || text[start] == '"'))
            ++start;
        if (text.size() - start < 32)
            continue;
        bool clean = true;
        for (std::size_t i = 0; i < 32; ++i)
        {
            const char c = text[start + i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            {
                clean = false;
                break;
            }
        }
        if (!clean)
            continue;
        if (!Test::Hex(text.substr(start, 32).c_str(), out, 16))
            continue;
        return true;
    }
    return false;
}

// Optional per profile DF 19 context, same shape the bot scripts use:
// two 32 character hex values named keyHex / ivHex (or key / iv). Looked
// up next to the injected DLL first, then next to the game executable.
void LoadInnerDf19(const char* dllDirectory)
{
    const char* directories[] = {dllDirectory, nullptr};
    char exeDirectory[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, exeDirectory, MAX_PATH);
    const std::string exe(exeDirectory);
    const std::size_t slash = exe.find_last_of("\\/");
    const std::string exeDir = slash == std::string::npos ? std::string() : exe.substr(0, slash + 1);
    directories[1] = exeDir.c_str();

    for (const char* directory : directories)
    {
        char path[MAX_PATH];
        std::snprintf(path, sizeof(path), "%sdf19.ini", directory);

        HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE)
            continue;

        char buffer[4096];
        DWORD read = 0;
        std::string text;
        if (ReadFile(file, buffer, sizeof(buffer), &read, nullptr) && read > 0)
            text.assign(buffer, read);
        CloseHandle(file);

        std::uint8_t key[16];
        std::uint8_t iv[16];
        const char* keyNames[] = {"keyHex", "key"};
        const char* ivNames[] = {"ivHex", "iv"};
        if (ReadHexValue(text, keyNames, 2, key) && ReadHexValue(text, ivNames, 2, iv))
        {
            Net::Frame::SetInnerDf19(key, iv);
            Core::Console::Log("[df19] profile context loaded from %s", path);
        }
        else
        {
            Core::Console::Log("[df19] df19.ini found but no valid keyHex/ivHex pair; DF 19 stays encrypted");
        }
        return;
    }

    Core::Console::Log("[df19] no df19.ini next to the DLL or the game executable;"
                       " DF 19 stays encrypted and the greeting hwid is not replaced");
}

std::string ModuleDirectory(HMODULE module)
{
    char path[MAX_PATH] = {};
    GetModuleFileNameA(module, path, MAX_PATH);
    std::string dir(path);
    const std::size_t slash = dir.find_last_of("\\/");
    return slash == std::string::npos ? std::string() : dir.substr(0, slash + 1);
}

bool WaitForModule(const char* name, std::size_t seconds)
{
    for (std::size_t i = 0; i < seconds * 4; ++i)
    {
        if (GetModuleHandleA(name) != nullptr)
            return true;
        Sleep(250);
    }
    return false;
}

DWORD WINAPI Bootstrap(LPVOID parameter)
{
    const HMODULE self = static_cast<HMODULE>(parameter);

    Core::Console::Open();
    Core::Console::Log("Amazing RP encrypted packet logger, built " __DATE__ " " __TIME__);

    Core::Console::Log("[self-test] aes128 %s, aes256 %s, sha1 %s, sha256 %s, hmac %s, pattern %s,"
                       " msgpack %s, inner4e %s, inner4e16 %s",
                 Test::Aes128() ? "ok" : "FAIL",
                 Test::Aes256() ? "ok" : "FAIL",
                 Test::Sha1() ? "ok" : "FAIL",
                 Test::Sha256() ? "ok" : "FAIL",
                 Test::Hmac() ? "ok" : "FAIL",
                 Test::PatternSmoke() ? "ok" : "FAIL",
                 Test::MsgPackSmoke() ? "ok" : "FAIL",
                 Test::Inner4ESmoke() ? "ok" : "FAIL",
                 Test::Inner4EPadBlockSmoke() ? "ok" : "FAIL");

    const std::string directory = ModuleDirectory(self);
    LoadInnerDf19(directory.c_str());
    Net::Spoof::Init(directory);

    if (!WaitForModule("aggmain.asi", 600) || !WaitForModule("azmp.dll", 600))
    {
        Core::Console::Log("[bootstrap] aggmain.asi / azmp.dll never appeared, giving up");
        return 0;
    }
    Core::Console::Log("[bootstrap] aggmain.asi at %08X, azmp.dll at %08X",
                       reinterpret_cast<unsigned>(GetModuleHandleA("aggmain.asi")),
                       reinterpret_cast<unsigned>(GetModuleHandleA("azmp.dll")));

    // The getter shape is common to many magic statics, so give the scan a
    // few tries right after load, then continue with whatever was found.
    bool resolved = false;
    for (int attempt = 0; attempt < 240 && !resolved; ++attempt)
    {
        resolved = Net::Session::ResolveGlobal();
        if (!resolved)
            Sleep(250);
    }
    if (!resolved)
    {
        Core::Console::Log("[bootstrap] packet_encryption getter not found in aggmain.asi;"
                           " frames will be logged as RAW");
    }

    bool attached = false;
    for (int attempt = 0; attempt < 240 && !attached; ++attempt)
    {
        attached = Net::AttachObserver();
        if (!attached)
            Sleep(250);
    }
    if (!attached)
        Core::Console::Log("[bootstrap] RakClient interface never became usable");

    // The key is read from the fixed key field of the singleton as soon as a
    // frame can verify it. Report the progress periodically and retry the
    // probe with the last remembered frame, so a burst that arrived before
    // the key was written still locks it later. After the lock the loop keeps
    // running as a health monitor: it re-reads the key field every 5 s and
    // prints a status line twice a minute, so a silent console always means
    // "no traffic", never "stalled logger". The status also counts changes of
    // the object's own rekey stamp: one change per frame proves the 25 s
    // check is an idle timer, not a 25 s periodic re-key.
    for (unsigned tick = 0;; ++tick)
    {
        Sleep(5000);
        if (!Net::Session::Constructed())
            Net::Session::ResolveGlobal();
        Net::Session::RetryCalibration();

        if (Net::Session::Locked())
        {
            // The object's own 25 s expiry check compares this stamp against
            // the current tick, so its age tells whether the timer side is
            // alive. Crossing the threshold is reported once and again only
            // after a rotation drops the age, so it cannot spam.
            static bool pastExpiry = false;
            const long long age = Net::Session::RekeyTickAge();
            if (age >= 25000 && !pastExpiry)
            {
                pastExpiry = true;
                Core::Console::Log("[timer] rekey stamp is %lld s old, expiry condition"
                                   " reached but no rotation (timer or server side)",
                                   age / 1000);
            }
            else if (age >= 0 && age < 25000)
                pastExpiry = false;

            if (tick % 6 != 5)
                continue;
            std::uint8_t key[16];
            Net::Session::Key(key);
            const long long ageSeconds = age >= 0 ? age / 1000 : -1;
            Core::Console::Log("[status] key locked at %08X + 0x%zX (%02X%02X%02X%02X...),"
                               " rotations %u, stamp age %lld s (%u changes), packets seen %u,"
                               " outgoing %u, frames %u, spoof %u replacements / %u regenerations"
                               " (%s), recv types %s",
                               static_cast<unsigned>(Net::Session::KeyBase()),
                               Net::Session::KeyOffset(), key[0], key[1], key[2], key[3],
                               Net::Session::Rotations(), ageSeconds,
                               Net::Session::RekeyStampChanges(),
                               static_cast<unsigned>(Net::PacketsSeen()),
                               static_cast<unsigned>(Net::OutgoingSeen()),
                               static_cast<unsigned>(Net::FramesSeen()),
                               Net::Spoof::Replacements(), Net::Spoof::Regenerations(),
                               Net::Spoof::Path().c_str(),
                               Net::IncomingSummary().c_str());
            continue;
        }

        Core::Console::Log("[bootstrap] waiting for the session key (objects %u,"
                           " constructed %u, shaped %u, candidates %u, packets seen %u,"
                           " outgoing %u, frames seen %u, recv types %s)",
                           static_cast<unsigned>(Net::Session::SlotCount()),
                           static_cast<unsigned>(Net::Session::SingletonCount()),
                           static_cast<unsigned>(Net::Session::ShapedCount()),
                           static_cast<unsigned>(Net::Session::CandidateCount()),
                           static_cast<unsigned>(Net::PacketsSeen()),
                           static_cast<unsigned>(Net::OutgoingSeen()),
                           static_cast<unsigned>(Net::FramesSeen()),
                           Net::IncomingSummary().c_str());
        const std::string shaped = Net::Session::ShapedSummary();
        if (shaped != "-")
            Core::Console::Log("[session] key field 0x%zX of shaped object(s): %s",
                               Net::Session::KeyFieldOffset(), shaped.c_str());

        // Packets without a single DF 63 frame mean the client is still in a
        // connection/UI phase or the server has not switched the channel on
        // yet; say so once a minute instead of leaving a silent console.
        if (tick % 12 == 5 && Net::FramesSeen() == 0 && Net::PacketsSeen() != 0)
            Core::Console::Log("[hint] traffic is flowing, but no DF 63 frame yet:"
                               " finish the connection and spawn, then frames appear");
    }
}

}

BOOL APIENTRY DllMain(HINSTANCE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(module);
        if (HANDLE thread = CreateThread(nullptr, 0, Bootstrap, module, 0, nullptr))
            CloseHandle(thread);
    }
    return TRUE;
}

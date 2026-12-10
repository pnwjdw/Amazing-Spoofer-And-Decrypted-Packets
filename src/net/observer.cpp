#include "net/observer.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "RakClientInterface.h"
#include "PluginInterface.h"
#include "InternalPacket.h"
#include "NetworkTypes.h"

#include "core/console.h"
#include "core/pattern.h"
#include "crypto/aes.h"
#include "crypto/sha256.h"
#include "net/frame.h"
#include "net/msgpack.h"
#include "net/session.h"
#include "spoof/spoof.h"

namespace Net {
namespace {
// azmp.dll layout (verified against the 0.3.7-R3-1 image). The vtable
// entries of the live client point at incremental-link thunks, so every
// comparison happens after the thunk chain is resolved to the real body.
constexpr std::uintptr_t kSampInfoOffset = 0x26E8DC;
constexpr std::uintptr_t kInterfaceOffset = 0x2C;
constexpr std::uintptr_t kAttachPluginRva = 0x3A5E0;
constexpr std::uintptr_t kReceiveRva = 0x34530;
constexpr std::size_t kAttachPluginSlot = 32;
constexpr std::size_t kReceiveSlot = 8;

// Function body fingerprints, used as a fallback when the vtable layout of
// another azmp build differs. AttachPlugin: thiscall, one argument, adds the
// plugin to the member list and immediately calls plugin->OnAttach(this).
// Receive: the classic SEH prologue of the RakNet packet pump.
constexpr char kAttachPluginPattern[] =
    "53 56 8B 74 24 0C 57 8B FC 8D 9F ?? ?? ?? ??";
constexpr char kReceivePattern[] =
    "6A FF 64 A1 00 00 00 00 68 ?? ?? ?? ?? 50 64 89 25 00 00 00 00";

constexpr std::size_t kWireHexLimit = 96;
constexpr std::size_t kPlainHexLimit = 256;

// InternalPacket field offsets of the azmp build (packed layout, see the
// callback) and the largest length still treated as a real packet.
constexpr std::size_t kMessageOffset = 0x00;
constexpr std::size_t kSplitIndexOffset = 0x13;
constexpr std::size_t kSplitCountOffset = 0x17;
constexpr std::size_t kBitsOffset = 0x2B;
constexpr std::size_t kDataOffset = 0x2F;
constexpr std::uint32_t kMaxBits = 70000 * 8;

// Outgoing messages above the MTU arrive as several internal packets sharing
// one messageNumber; they are glued back together before parsing so a long
// frame is not cut at the fragment boundary.
struct PendingSplit
{
    unsigned count = 0;
    unsigned filled = 0;
    std::vector<std::vector<std::uint8_t>> parts;
};

std::map<unsigned, PendingSplit> g_splits;
constexpr std::size_t kMaxPendingSplits = 32;

std::recursive_mutex g_reportLock;

std::size_t g_packetsSeen = 0;
std::size_t g_framesSeen = 0;
std::size_t g_sendsSeen = 0;
std::size_t g_incomingTypes[256] = {};

std::string ToHex(const std::uint8_t* data, std::size_t size, std::size_t limit)
{
    std::string out;
    out.reserve(size < limit ? size * 3 : limit * 3 + 4);
    const std::size_t shown = size < limit ? size : limit;
    static const char* digits = "0123456789ABCDEF";
    for (std::size_t i = 0; i < shown; ++i)
    {
        if (i != 0)
            out += ' ';
        out += digits[data[i] >> 4];
        out += digits[data[i] & 0x0F];
    }
    if (size > shown)
        out += " ...";
    return out;
}

std::string ToAscii(const std::uint8_t* data, std::size_t size, std::size_t limit)
{
    std::string out;
    out.reserve(size < limit ? size + 4 : limit + 4);
    const std::size_t shown = size < limit ? size : limit;
    for (std::size_t i = 0; i < shown; ++i)
        out += data[i] >= 0x20 && data[i] < 0x7F ? static_cast<char>(data[i]) : '.';
    if (size > shown)
        out += "...";
    return out;
}

// RakNet control packets that a plugin can observe on the receive path.
// Naming them turns a console full of "packets but no frames" into a readable
// connection state instead of a silent unknown.
const char* RakNetName(unsigned id)
{
    switch (id)
    {
    case 0x0B: return "secured connection response";
    case 0x0C: return "secured connection confirmation";
    case 0x0D: return "rpc mapping";
    case 0x0F: return "detect lost connections";
    case 0x13: return "rpc";
    case 0x14: return "rpc reply";
    case 0x15: return "broadcast pings";
    case 0x16: return "random seed";
    case 0x17: return "connection accepted";
    case 0x18: return "connection attempt failed";
    case 0x1A: return "new incoming connection";
    case 0x1B: return "no free incoming connections";
    case 0x1C: return "disconnection notification";
    case 0x1E: return "connection lost";
    case 0x1F: return "rsa public key mismatch";
    case 0x20: return "banned";
    case 0x22: return "invalid password";
    case 0x23: return "modified packet";
    case 0x24: return "timestamp";
    case 0x25: return "pong";
    default: return nullptr;
    }
}

// 0xDF is also azmp's own id space outside the DF 63 framing, and the second
// byte names the kind: 0x28 is an entity update whose third byte says whether
// it carries a chat line (0x02, CP1251 text and colour tags) or a position
// sync, 0x0B the greeting that precedes the hello, 0x50 a world status tick,
// 0x67 a short keepalive.
const char* AzmpName(unsigned id, unsigned subtype, unsigned sub)
{
    if (id != 0xDF)
        return nullptr;
    switch (subtype)
    {
    case 0x0B: return "azmp greeting";
    case 0x0C: return "azmp state tick";
    case 0x28: return sub == 0x02 ? "azmp chat line" : "azmp entity sync";
    case 0x50: return "azmp world status";
    case 0x67: return "azmp keepalive";
    default: return "azmp control";
    }
}

// Non frame packets are summarized instead of dumped: the first three of a
// type with a short hex head, then every 40th, so a connect loop or a ping
// flood stays visible without drowning the real frames.
void NoteOtherPacket(const std::uint8_t* data, std::size_t size)
{
    static unsigned counts[256] = {};
    static unsigned shown[256] = {};
    const unsigned id = data[0];
    const unsigned count = ++counts[id];
    if (shown[id] >= 3 && count % 40 != 0)
        return;
    ++shown[id];
    const char* name = AzmpName(id, size > 1 ? data[1] : 0, size > 2 ? data[2] : 0);
    if (name == nullptr)
        name = RakNetName(id);
    Core::Console::Log("  packet 0x%02X #%u%s%s: %s",
                       id, count, name ? ", " : "", name ? name : "",
                       ToHex(data, size, 48).c_str());
}

// CEF envelopes are parsed in Frame::ParseCef (both the FC 0E / D2 8C player
// form and the FC 10 sender form); this file only formats the result.


class PacketObserver final : public PluginInterface
{
public:
    void OnAttach(RakPeerInterface*) override
    {
        Core::Console::Log("[observer] attached to the live RakClient");
    }

    PluginReceiveResult OnReceive(RakPeerInterface*, Packet* packet) override
    {
        if (packet != nullptr && packet->data != nullptr)
            LogIncoming(packet->data, packet->length);
        return RR_CONTINUE_PROCESSING;
    }

    // azmp compiles RakNet with the packed InternalPacket layout: the dump
    // builds packets with dataBitLength at +0x2B (both halves of the 64-bit
    // nextActionTime at +0x23 are OR-ed to test idleness) and the data pointer
    // at +0x2F, which the send loop frees after the callbacks. The public
    // header is default aligned, so both fields are read by offset here.
    void OnInternalPacket(InternalPacket* internalPacket, unsigned, PlayerID,
                          RakNetTime, bool isSend) override
    {
        if (internalPacket == nullptr)
            return;
        const auto* raw = reinterpret_cast<const std::uint8_t*>(internalPacket);
        const std::uint32_t bits = Frame::ReadLe32(raw + kBitsOffset);
        const auto* data = *reinterpret_cast<const std::uint8_t* const*>(raw + kDataOffset);

        static unsigned seen = 0;
        if (++seen <= 6)
            Core::Console::Log("[raw internal] isSend=%d bits=%u data=%08X head=%02X%02X",
                               isSend ? 1 : 0, static_cast<unsigned>(bits),
                               static_cast<unsigned>(reinterpret_cast<std::uintptr_t>(data)),
                               data ? data[0] : 0, data ? data[1] : 0);

        if (!isSend)
            return;
        ++g_sendsSeen;
        if (data == nullptr)
            return;

        const std::size_t size = (bits + 7u) / 8u;
        if (size == 0 || bits > kMaxBits)
        {
            static unsigned anomalies = 0;
            if (anomalies++ < 3)
                Core::Console::Log("[raw internal] implausible length %u bits, skipped", bits);
            return;
        }

        const unsigned message =
            *reinterpret_cast<const std::uint16_t*>(raw + kMessageOffset);
        const unsigned index = Frame::ReadLe32(raw + kSplitIndexOffset);
        const unsigned count = Frame::ReadLe32(raw + kSplitCountOffset);
        if (count > 1 && count <= 256 && index < count)
        {
            static unsigned splits = 0;
            if (splits++ < 5)
                Core::Console::Log("[raw internal] split message %u, part %u/%u, %zu bytes",
                                   message, index + 1, count, size);
            Reassemble(message, index, count, data, size);
            return;
        }
        LogOutgoing(data, size);
    }

    // Socket boundary hook. In this azmp build it is not called from the
    // RakClient pump (a live run produced zero calls while sends were
    // happening), so the frame itself is taken from OnInternalPacket. Kept as
    // a fallback for builds that do raise it, where it would give the exact
    // datagram boundary.
    void OnDirectSocketSend(const char* data, unsigned bitsUsed, PlayerID) override
    {
        if (data == nullptr)
            return;
        ++g_sendsSeen;
        ++g_packetsSeen;
        static unsigned seen = 0;
        if (++seen <= 3)
            Core::Console::Log("[raw send] %u bytes: %s", bitsUsed / 8,
                               ToHex(reinterpret_cast<const std::uint8_t*>(data),
                                     bitsUsed / 8, 48).c_str());
        LogOutgoingDatagram(reinterpret_cast<const std::uint8_t*>(data), bitsUsed / 8);
    }

    void OnDirectSocketReceive(const char* data, unsigned bitsUsed, PlayerID) override
    {
        if (data == nullptr)
            return;
        static unsigned seen = 0;
        if (++seen <= 3)
            Core::Console::Log("[raw recv] %u bytes: %s", bitsUsed / 8,
                               ToHex(reinterpret_cast<const std::uint8_t*>(data),
                                     bitsUsed / 8, 48).c_str());
    }

private:
    void LogIncoming(const std::uint8_t* data, std::size_t size)
    {
        ++g_packetsSeen;
        if (size != 0)
            ++g_incomingTypes[data[0]];
        if (!Frame::IsFrame(data, size))
        {
            if (size != 0)
                NoteOtherPacket(data, size);
            return;
        }
        ++g_framesSeen;

        if (Frame::IsHello(data, size))
        {
            Core::Console::Log("[RECV 223] hello response (%u digits): %s",
                         static_cast<unsigned>(size - 4), ToAscii(data, size, kWireHexLimit).c_str());
            return;
        }

        Frame::Outer outer{};
        if (!Frame::ParseOuter(data, size, outer))
        {
            Core::Console::Log("[RECV 223] short DF 63 frame (%zu bytes): %s",
                         size, ToHex(data, size, kWireHexLimit).c_str());
            return;
        }

        if (Session::OfferIncomingFrame(data, size) != Session::Calibration::Locked)
        {
            Core::Console::Log("[RECV 223] raw frame (%zu bytes, waiting for the session key): %s",
                         size, ToHex(data, size, kWireHexLimit).c_str());
            return;
        }

        std::uint8_t key[16];
        Session::Key(key);
        const Crypto::Aes aes(key, 16);
        std::vector<std::uint8_t> plain(outer.cipherSize);
        Crypto::DecryptCbc(aes, outer.iv, outer.cipher, outer.cipherSize, plain.data());

        std::size_t unpadded = 0;
        if (!Crypto::UnpadPkcs7(plain.data(), outer.cipherSize, unpadded)
            || unpadded < 4)
        {
            ++failures_;
            Core::Console::Log("[RECV 223] decrypt failed (%zu bytes): %s",
                         size, ToHex(data, size, kWireHexLimit).c_str());
            if (failures_ >= 8)
            {
                Session::Invalidate();
                failures_ = 0;
            }
            return;
        }
        failures_ = 0;
        plain.resize(unpadded);

        const std::uint32_t sequence = Frame::ReadLe32(plain.data());
        if (plain.size() == 4)
        {
            Core::Console::Log("[RECV 223] heartbeat, sequence=%u", sequence);
            return;
        }
        const unsigned packetId = plain[4] == Frame::kCefId ? 252 : 223;
        Report("RECV", packetId, sequence, data, size, plain.data() + 4, plain.size() - 4,
               outer.tailSize);
    }

    // Parts of one message are delivered in order and retransmission repeats a
    // single part, so a slot keeps the parts by index and the frame is parsed
    // once all of them are present.
    void Reassemble(unsigned message, unsigned index, unsigned count,
                    const std::uint8_t* data, std::size_t size)
    {
        auto found = g_splits.find(message);
        if (found == g_splits.end() || found->second.count != count)
        {
            if (g_splits.size() >= kMaxPendingSplits)
                g_splits.erase(g_splits.begin());
            PendingSplit& fresh = g_splits[message];
            fresh.count = count;
            fresh.parts.assign(count, std::vector<std::uint8_t>());
            found = g_splits.find(message);
        }

        PendingSplit& slot = found->second;
        if (slot.parts[index].empty())
        {
            slot.parts[index].assign(data, data + size);
            ++slot.filled;
        }
        if (slot.filled < slot.count)
            return;

        std::vector<std::uint8_t> whole;
        std::size_t total = 0;
        for (const auto& part : slot.parts)
            total += part.size();
        whole.reserve(total);
        for (const auto& part : slot.parts)
            whole.insert(whole.end(), part.begin(), part.end());
        g_splits.erase(found);
        LogOutgoing(whole.data(), whole.size());
    }

    void LogOutgoing(const std::uint8_t* data, std::size_t size)
    {
        ++g_packetsSeen;
        if (!Frame::IsFrame(data, size))
            return;
        ++g_framesSeen;
        if (Frame::IsHello(data, size))
        {
            Core::Console::Log("[SEND 223] hello request (%u digits): %s",
                         static_cast<unsigned>(size - 4), ToAscii(data, size, kWireHexLimit).c_str());
            return;
        }

        Frame::Outer outer{};
        if (!Frame::ParseOuter(data, size, outer))
            return;

        const bool wasLocked = Session::Locked();
        std::uint32_t nonce = 0;
        if (Session::OfferOutgoingFrame(data, size, nonce) != Session::Calibration::Locked)
        {
            Core::Console::Log("[SEND 223] raw frame (%zu bytes, waiting for the session key): %s",
                         size, ToHex(data, size, kWireHexLimit).c_str());
            return;
        }
        // A fresh calibration just proved this counter cryptographically; the
        // tracker must continue from it, not from the injection point.
        if (!wasLocked)
            sendNonce_ = nonce;

        std::uint8_t key[16];
        Session::Key(key);

        std::vector<std::uint8_t> plain;
        if (!RecoverOutgoing(key, outer, nonce, plain))
        {
            Core::Console::Log("[SEND 223] nonce recovery failed (%zu bytes): %s",
                         size, ToHex(data, size, kWireHexLimit).c_str());
            return;
        }

        if (plain.size() == 4)
        {
            Core::Console::Log("[SEND 223] heartbeat, nonce=%u", nonce);
            return;
        }

        // The five fingerprint packets are rewritten here, while the frame is
        // decrypted and not yet sent. The values keep their length, so the
        // envelope and the frame keep theirs and the rebuilt cipher fits the
        // internal packet buffer exactly. Only DF 4E is rebuilt: its static
        // key is the one used to wrap it again.
        std::vector<std::uint8_t> originalWire;
        if (Spoof::Enabled() && plain.size() >= 7 && plain[4] == Frame::kEnvelopeId
            && plain[5] == 0x19 && Frame::HasInnerDf19())
        {
            // The greeting token rides under DF 19 with the per profile key and
            // the same length after the rewrite, so the third header byte and
            // the padding are kept and only the cipher is built again.
            const std::lock_guard<std::recursive_mutex> hold(g_reportLock);
            const Frame::DecodedInner inner =
                Frame::DecodeEnvelope(plain.data() + 4, plain.size() - 4);
            std::vector<std::uint8_t> token = inner.payload;
            if (inner.decrypted && Spoof::RewriteDf19Token(token))
            {
                originalWire.assign(data, data + size);

                const std::size_t cipherSize = Crypto::PaddedSize(token.size());
                const std::size_t envelopeSize = 3 + cipherSize;
                const std::size_t newPlainSize = 4 + envelopeSize;
                const std::size_t outerCipher = Crypto::PaddedSize(newPlainSize);
                if (newPlainSize != plain.size() || outerCipher != outer.cipherSize)
                {
                    Core::Console::Log("[spoof] token size would change (%zu -> %zu bytes),"
                                       " original kept", plain.size(), newPlainSize);
                }
                else
                {
                    std::vector<std::uint8_t> envelope(envelopeSize, 0);
                    std::memcpy(envelope.data(), plain.data() + 4, 3);
                    std::memcpy(envelope.data() + 3, token.data(), token.size());
                    const std::size_t innerPad = cipherSize - token.size();
                    for (std::size_t i = 0; i < innerPad; ++i)
                        envelope[3 + token.size() + i] = static_cast<std::uint8_t>(innerPad);
                    const Frame::InnerKey& innerKey = Frame::InnerDf19();
                    const Crypto::Aes innerAes(innerKey.key, 16);
                    Crypto::EncryptCbc(innerAes, innerKey.iv, envelope.data() + 3,
                                       cipherSize, envelope.data() + 3);

                    std::vector<std::uint8_t> rebuilt(outerCipher, 0);
                    std::memcpy(rebuilt.data(), plain.data(), 4);
                    std::memcpy(rebuilt.data() + 4, envelope.data(), envelopeSize);
                    const std::size_t outerPad = outerCipher - newPlainSize;
                    for (std::size_t i = 0; i < outerPad; ++i)
                        rebuilt[newPlainSize + i] = static_cast<std::uint8_t>(outerPad);

                    const std::uint8_t rawNonce[4] = {
                        static_cast<std::uint8_t>(nonce),
                        static_cast<std::uint8_t>(nonce >> 8),
                        static_cast<std::uint8_t>(nonce >> 16),
                        static_cast<std::uint8_t>(nonce >> 24),
                    };
                    std::uint8_t derived[32];
                    Crypto::HmacSha256(key, 16, rawNonce, sizeof(rawNonce), derived);
                    std::uint8_t freshIv[16];
                    Spoof::RandomBytes(freshIv, sizeof(freshIv));

                    auto* writable = const_cast<std::uint8_t*>(data);
                    std::memcpy(writable + 2, freshIv, sizeof(freshIv));
                    const Crypto::Aes outerAes(derived, 32);
                    Crypto::EncryptCbc(outerAes, freshIv, rebuilt.data(), rebuilt.size(),
                                       writable + 18);

                    plain.assign(rebuilt.begin(), rebuilt.begin() + newPlainSize);

                    Core::Console::Log("[SEND ORIGINAL] wire %zu bytes (tail %zu): %s", size,
                                       outer.tailSize,
                                       ToHex(originalWire.data(), size, kWireHexLimit).c_str());
                    Core::Console::Log("[SEND REPLACEMENT] wire %zu bytes, fresh IV, nonce %u:"
                                       " %s", size, nonce,
                                       ToHex(data, size, kWireHexLimit).c_str());
                }
            }
        }

        if (Spoof::Enabled() && plain.size() > 29 && plain[4] == Frame::kEnvelopeId
            && plain[5] == 0x4E)
        {
            const std::lock_guard<std::recursive_mutex> hold(g_reportLock);
            const Frame::DecodedInner inner =
                Frame::DecodeEnvelope(plain.data() + 4, plain.size() - 4);
            std::vector<std::uint8_t> payload = inner.payload;
            if (inner.decrypted && Spoof::Rewrite(payload))
            {
                originalWire.assign(data, data + size);

                // The envelope keeps its header and padding byte count: an
                // unchanged payload length yields the old cipher size, so the
                // frame written back has exactly the original length. PKCS#7
                // always appends 1..16 bytes, so an aligned payload still takes
                // a whole extra block.
                const std::size_t envelopeCipher = Crypto::PaddedSize(payload.size());
                const std::size_t envelopeSize = 10 + envelopeCipher;
                const std::size_t newPlainSize = 4 + envelopeSize;
                const std::size_t outerCipher = Crypto::PaddedSize(newPlainSize);
                if (newPlainSize != plain.size() || outerCipher != outer.cipherSize)
                {
                    Core::Console::Log("[spoof] size would change (%zu -> %zu bytes),"
                                       " original kept", plain.size(), newPlainSize);
                }
                else
                {
                    std::vector<std::uint8_t> envelope(envelopeSize, 0);
                    envelope[0] = Frame::kEnvelopeId;
                    envelope[1] = 0x4E;
                    Frame::WriteLe32(envelope.data() + 2,
                                     static_cast<std::uint32_t>(payload.size()));
                    Frame::WriteLe32(envelope.data() + 6,
                                     static_cast<std::uint32_t>(envelopeCipher));
                    std::memcpy(envelope.data() + 10, payload.data(), payload.size());

                    const std::size_t innerPad = envelopeCipher - payload.size();
                    for (std::size_t i = 0; i < innerPad; ++i)
                        envelope[10 + payload.size() + i] = static_cast<std::uint8_t>(innerPad);
                    const Frame::InnerKey& innerKey = Frame::InnerDf4E();
                    const Crypto::Aes innerAes(innerKey.key, 16);
                    Crypto::EncryptCbc(innerAes, innerKey.iv, envelope.data() + 10,
                                       envelopeCipher, envelope.data() + 10);

                    std::vector<std::uint8_t> rebuilt(outerCipher, 0);
                    std::memcpy(rebuilt.data(), plain.data(), 4);
                    std::memcpy(rebuilt.data() + 4, envelope.data(), envelopeSize);
                    const std::size_t outerPad = outerCipher - newPlainSize;
                    for (std::size_t i = 0; i < outerPad; ++i)
                        rebuilt[newPlainSize + i] = static_cast<std::uint8_t>(outerPad);

                    const std::uint8_t rawNonce[4] = {
                        static_cast<std::uint8_t>(nonce),
                        static_cast<std::uint8_t>(nonce >> 8),
                        static_cast<std::uint8_t>(nonce >> 16),
                        static_cast<std::uint8_t>(nonce >> 24),
                    };
                    std::uint8_t derived[32];
                    Crypto::HmacSha256(key, 16, rawNonce, sizeof(rawNonce), derived);
                    std::uint8_t freshIv[16];
                    Spoof::RandomBytes(freshIv, sizeof(freshIv));

                    auto* writable = const_cast<std::uint8_t*>(data);
                    std::memcpy(writable + 2, freshIv, sizeof(freshIv));
                    const Crypto::Aes outerAes(derived, 32);
                    Crypto::EncryptCbc(outerAes, freshIv, rebuilt.data(), rebuilt.size(),
                                       writable + 18);

                    plain.assign(rebuilt.begin(), rebuilt.begin() + newPlainSize);

                    Core::Console::Log("[SEND ORIGINAL] wire %zu bytes (tail %zu): %s", size,
                                       outer.tailSize,
                                       ToHex(originalWire.data(), size, kWireHexLimit).c_str());
                    Core::Console::Log("[SEND REPLACEMENT] wire %zu bytes, fresh IV, nonce %u:"
                                       " %s", size, nonce,
                                       ToHex(data, size, kWireHexLimit).c_str());
                }
            }
        }

        const unsigned packetId = plain[4] == Frame::kCefId ? 252 : 223;
        Report("SEND", packetId, nonce, data, size, plain.data() + 4, plain.size() - 4,
               outer.tailSize);
    }

    // A socket datagram carries the RakNet datagram header before the user
    // message, so the frame may not start at offset 0. Scan the first bytes
    // for the DF 63 signature and hand everything after it to the regular
    // outgoing path. A few frameless datagrams are printed once to show the
    // real layout in the console.
    void LogOutgoingDatagram(const std::uint8_t* data, std::size_t size)
    {
        if (size >= 2 && data[0] == 0xDF && data[1] == 0x63)
        {
            LogOutgoing(data, size);
            return;
        }

        const std::size_t scanLimit = size < 64 ? size : 64;
        for (std::size_t offset = 1; offset + 2 <= scanLimit; ++offset)
        {
            if (data[offset] != 0xDF || data[offset + 1] != 0x63)
                continue;

            const std::size_t rest = size - offset;
            if (rest < 34 && !Frame::IsHello(data + offset, rest))
                continue;

            Core::Console::Log("[SEND 223] frame at datagram offset %zu (datagram %zu bytes): %s",
                         offset, size, ToHex(data, size, kWireHexLimit).c_str());
            LogOutgoing(data + offset, rest);
            return;
        }

        static unsigned shown = 0;
        if (shown++ < 4)
            Core::Console::Log("[SEND 223] datagram without a DF 63 frame (%zu bytes): %s",
                         size, ToHex(data, size, kWireHexLimit).c_str());
    }

    // The outgoing AES-256 key is HMAC(sessionKey, nonce); the nonce itself
    // is a plain counter. The tracker holds the next expected value, so that
    // one is tried first and then a window forward. If the tracker ever sits
    // in the wrong place, a first block test sweeps the whole counter range.
    bool FirstBlockMatches(const std::uint8_t key[16], const Frame::Outer& outer,
                           std::uint32_t candidate)
    {
        const std::uint8_t raw[4] = {
            static_cast<std::uint8_t>(candidate),
            static_cast<std::uint8_t>(candidate >> 8),
            static_cast<std::uint8_t>(candidate >> 16),
            static_cast<std::uint8_t>(candidate >> 24),
        };
        std::uint8_t derived[32];
        Crypto::HmacSha256(key, 16, raw, sizeof(raw), derived);
        const Crypto::Aes aes(derived, 32);
        std::uint8_t block[16];
        std::uint8_t plain[16];
        aes.DecryptBlock(outer.cipher, block);
        for (int i = 0; i < 16; ++i)
            plain[i] = static_cast<std::uint8_t>(block[i] ^ outer.iv[i]);
        if (Frame::ReadLe32(plain) != candidate)
            return false;
        // An envelope id, or a heartbeat that ends right after the counter.
        return plain[4] == Frame::kEnvelopeId || plain[4] == Frame::kCefId
            || plain[4] == Frame::kServerCefId || (plain[4] >= 1 && plain[4] <= 16);
    }

    bool TryOutgoing(const std::uint8_t key[16], const Frame::Outer& outer,
                     std::uint32_t candidate, std::uint32_t& nonce,
                     std::vector<std::uint8_t>& plain)
    {
        std::uint8_t derived[32];
        const std::uint8_t raw[4] = {
            static_cast<std::uint8_t>(candidate),
            static_cast<std::uint8_t>(candidate >> 8),
            static_cast<std::uint8_t>(candidate >> 16),
            static_cast<std::uint8_t>(candidate >> 24),
        };
        Crypto::HmacSha256(key, 16, raw, sizeof(raw), derived);
        const Crypto::Aes aes(derived, 32);
        plain.assign(outer.cipherSize, 0);
        Crypto::DecryptCbc(aes, outer.iv, outer.cipher, outer.cipherSize, plain.data());

        std::size_t unpadded = 0;
        if (!Crypto::UnpadPkcs7(plain.data(), outer.cipherSize, unpadded) || unpadded < 4)
            return false;
        plain.resize(unpadded);
        if (Frame::ReadLe32(plain.data()) != candidate)
            return false;
        if (plain.size() > 4 && plain[4] != Frame::kEnvelopeId && plain[4] != Frame::kCefId
            && plain[4] != Frame::kServerCefId)
            return false;

        nonce = candidate;
        sendNonce_ = candidate + 1;
        return true;
    }

    bool RecoverOutgoing(const std::uint8_t key[16], const Frame::Outer& outer,
                         std::uint32_t& nonce, std::vector<std::uint8_t>& plain)
    {
        static constexpr std::uint32_t kWindow = 1024;
        for (std::uint32_t step = 0; step <= kWindow; ++step)
        {
            if (TryOutgoing(key, outer, sendNonce_ + step, nonce, plain))
                return true;
        }
        for (std::uint32_t candidate = 0; candidate < 0x10000; ++candidate)
        {
            if (!FirstBlockMatches(key, outer, candidate))
                continue;
            if (!TryOutgoing(key, outer, candidate, nonce, plain))
                continue;
            Core::Console::Log("[SEND 223] nonce tracker resynced at %u", candidate);
            return true;
        }
        return false;
    }

    void Report(const char* direction, unsigned id, std::uint32_t sequence,
                const std::uint8_t* wire, std::size_t wireSize,
                const std::uint8_t* envelope, std::size_t envelopeSize,
                std::size_t tailSize)
    {
        // Receive and send run in different threads of the RakNet pump, so a
        // packet block is held under one lock: without it the lines of two
        // packets interleave and a block loses its own envelope.
        const std::lock_guard<std::recursive_mutex> hold(g_reportLock);
        Core::Console::Log("================== [%s] packet %u ==================", direction, id);
        Core::Console::Log("  wire     : %zu bytes, tail %zu: %s",
                     wireSize, tailSize, ToHex(wire, wireSize, kWireHexLimit).c_str());
        Core::Console::Log("  sequence : %u", sequence);

        const Frame::DecodedInner inner = Frame::DecodeEnvelope(envelope, envelopeSize);
        std::string layerNote;
        if (envelope[0] == Frame::kEnvelopeId)
        {
            if (inner.subtype == Frame::kRekeyId && !inner.decrypted)
                layerNote = "DF inner raw, rekey / key exchange";
            else
                layerNote = std::string("DF ") + (inner.decrypted ? "inner decrypted" : "inner raw");
        }
        else if (envelope[0] == Frame::kCefId || envelope[0] == Frame::kServerCefId)
            layerNote = "CEF envelope as is";
        else
            layerNote = "envelope as is";

        Core::Console::Log("  envelope : %s, %zu bytes: %s",
                     layerNote.c_str(), envelopeSize,
                     ToHex(envelope, envelopeSize, kPlainHexLimit).c_str());
        Core::Console::Log("  ascii    : %s",
                     ToAscii(inner.payload.data(), inner.payload.size(), kPlainHexLimit).c_str());

        if (inner.payload.empty())
            return;

        const Frame::CefMessage cef = Frame::ParseCef(inner.payload.data(), inner.payload.size());
        if (cef.valid)
        {
            const char* form = cef.form == Frame::PayloadForm::PlainLength ? "length prefixed"
                             : cef.form == Frame::PayloadForm::HeaderLength ? "header length"
                             : "no length";
            if (!cef.sender.empty())
                Core::Console::Log("  cef      : subtype 0x%02X, sender \"%s\", name \"%s\", payload %zu (%s)",
                             cef.subtype, cef.sender.c_str(), cef.name.c_str(),
                             cef.payloadSize, form);
            else
                Core::Console::Log("  cef      : subtype 0x%02X, player %u, name \"%s\", payload %zu (%s)",
                             cef.subtype, cef.player, cef.name.c_str(), cef.payloadSize, form);
            if (cef.payloadSize == 0)
            {
                Core::Console::Log("  msgpack  : (empty)");
                return;
            }
            std::string json;
            if (MsgPack::Format(cef.payload, cef.payloadSize, json))
                Core::Console::Log("  msgpack  : %s", json.c_str());
            else
                Core::Console::Log("  msgpack  : <unparsed> %s",
                             ToHex(cef.payload, cef.payloadSize, kWireHexLimit).c_str());
            return;
        }

        if (inner.payload[0] == Frame::kCefId || inner.payload[0] == Frame::kServerCefId)
        {
            std::string json;
            if (MsgPack::Format(inner.payload.data() + 1, inner.payload.size() - 1, json))
            {
                Core::Console::Log("  msgpack  : %s", json.c_str());
                return;
            }
        }

        if (inner.payload[0] != Frame::kEnvelopeId)
        {
            std::string json;
            if (MsgPack::Format(inner.payload.data(), inner.payload.size(), json))
                Core::Console::Log("  msgpack  : %s", json.c_str());
        }
    }

    std::uint32_t sendNonce_ = 0;
    std::size_t failures_ = 0;
};

} // anonymous namespace

} // namespace Net

void PluginInterface::OnDetach(RakPeerInterface*) {}
void PluginInterface::OnInitialize(RakPeerInterface*) {}
void PluginInterface::Update(RakPeerInterface*) {}
void PluginInterface::OnDisconnect(RakPeerInterface*) {}
void PluginInterface::OnCloseConnection(RakPeerInterface*, PlayerID) {}
void PluginInterface::OnDirectSocketSend(const char*, unsigned, PlayerID) {}
void PluginInterface::OnDirectSocketReceive(const char*, unsigned, PlayerID) {}

namespace Net {
namespace {

PacketObserver g_observer;

}

std::size_t PacketsSeen()
{
    return g_packetsSeen;
}

std::size_t OutgoingSeen()
{
    return g_sendsSeen;
}

std::size_t FramesSeen()
{
    return g_framesSeen;
}

std::string IncomingSummary()
{
    std::string out;
    char part[24];
    for (int printed = 0; printed < 5; ++printed)
    {
        std::size_t best = 0;
        unsigned bestType = 0;
        for (unsigned type = 0; type < 256; ++type)
        {
            if (g_incomingTypes[type] > best)
            {
                best = g_incomingTypes[type];
                bestType = type;
            }
        }
        if (best == 0)
            break;
        g_incomingTypes[bestType] = 0;
        std::snprintf(part, sizeof(part), "%s%02X:%u", out.empty() ? "" : " ", bestType,
                      static_cast<unsigned>(best));
        out += part;
    }
    return out.empty() ? "-" : out;
}

namespace {

// Resolves an incremental-link thunk chain (jmp rel32, optionally preceded
// by "sub ecx, imm32", or jmp [abs32]) down to the real function body.
std::uint32_t ResolveThunk(std::uintptr_t base, std::uint32_t rva)
{
    for (int hop = 0; hop < 8; ++hop)
    {
        std::uint8_t head[2] = {};
        if (!Core::Pattern::ReadBytes(base + rva, head, sizeof(head)))
            return 0;

        if (head[0] == 0xE9 || (head[0] == 0x81 && head[1] == 0xE9))
        {
            // "jmp rel32" is 5 bytes; "sub ecx, imm32; jmp rel32" adds 6.
            const std::uint32_t next = head[0] == 0xE9 ? rva + 5 : rva + 11;
            std::int32_t rel = 0;
            if (!Core::Pattern::ReadBytes(base + rva + (head[0] == 0xE9 ? 1 : 7),
                                          &rel, sizeof(rel)))
                return 0;
            rva = static_cast<std::uint32_t>(next + rel);
            continue;
        }
        if (head[0] == 0xFF && head[1] == 0x25)
        {
            std::uint32_t target = 0;
            if (!Core::Pattern::ReadBytes(base + rva + 2, &target, sizeof(target)))
                return 0;
            if (!Core::Pattern::ReadBytes(target, &target, sizeof(target)))
                return 0;
            rva = target - static_cast<std::uint32_t>(base);
            continue;
        }
        return rva; // a real body
    }
    return 0;
}

// Reads a vtable slot and returns the resolved body RVA, 0 on failure.
std::uint32_t SlotBody(std::uintptr_t base, std::uint32_t vtable, std::size_t slot)
{
    std::uint32_t entry = 0;
    if (!Core::Pattern::ReadBytes(vtable + slot * 4, &entry, sizeof(entry)) || entry == 0)
        return 0;
    if (entry < base || entry - base > 0x10000000)
        return 0;
    return ResolveThunk(base, entry - static_cast<std::uint32_t>(base));
}

}

bool AttachObserver()
{
    const char* reason = nullptr;

    const HMODULE azmp = GetModuleHandleA("azmp.dll");
    if (azmp == nullptr)
        reason = "azmp.dll is not loaded";

    std::uintptr_t base = 0;
    std::uint32_t sampInfo = 0;
    std::uint32_t client = 0;
    std::uint32_t vtable = 0;

    if (reason == nullptr)
    {
        base = reinterpret_cast<std::uintptr_t>(azmp);
        if (!Core::Pattern::ReadBytes(base + kSampInfoOffset, &sampInfo, sizeof(sampInfo)) || sampInfo == 0)
            reason = "sampInfo is not initialized yet";
    }
    if (reason == nullptr
        && (!Core::Pattern::ReadBytes(sampInfo + kInterfaceOffset, &client, sizeof(client)) || client == 0))
        reason = "RakClientInterface is not initialized yet";
    if (reason == nullptr
        && (!Core::Pattern::ReadBytes(client, &vtable, sizeof(vtable)) || vtable == 0))
        reason = "RakClient vtable is not readable yet";

    // The verified layout expects AttachPlugin in slot 32 and Receive in
    // slot 8, compared as resolved function bodies. On another azmp build
    // the fallback scans every resolved slot for the body fingerprints and
    // takes the slots that match.
    std::uint32_t attachRva = 0;
    std::uint32_t receiveRva = 0;
    if (reason == nullptr)
    {
        attachRva = SlotBody(base, vtable, kAttachPluginSlot);
        receiveRva = SlotBody(base, vtable, kReceiveSlot);

        if (attachRva != kAttachPluginRva || receiveRva != kReceiveRva)
        {
            for (std::size_t slot = 0; slot < 64 && (!attachRva || !receiveRva); ++slot)
            {
                const std::uint32_t body = SlotBody(base, vtable, slot);
                if (body == 0)
                    continue;

                Core::Pattern::Region region{base + body, 0x30};
                if (!attachRva && Core::Pattern::Count(region, kAttachPluginPattern) == 1)
                    attachRva = body;
                if (!receiveRva && Core::Pattern::Count(region, kReceivePattern) == 1)
                    receiveRva = body;
            }

            if (attachRva != kAttachPluginRva || receiveRva != kReceiveRva)
            {
                static char details[96];
                std::snprintf(details, sizeof(details),
                              "vtable mismatch (attach %06X, receive %06X)", attachRva, receiveRva);
                reason = details;
            }
            else
            {
                Core::Console::Log("[observer] non-default vtable layout, functions located"
                                   " by body fingerprints (attach %06X, receive %06X)",
                                   attachRva, receiveRva);
            }
        }
    }

    if (reason != nullptr)
    {
        static unsigned misses = 0;
        if (++misses % 20 == 1)
            Core::Console::Log("[observer] attach deferred: %s", reason);
        return false;
    }

    // The virtual call goes through vtable slot 32 of the live object; the
    // slot is the one verified above (thunk chains resolve to AttachPlugin).
    reinterpret_cast<RakClientInterface*>(client)->AttachPlugin(&g_observer);

    Core::Console::Log("[observer] RakClient at %08X (sampInfo %08X), plugin registered",
                 client, sampInfo);
    return true;
}

}

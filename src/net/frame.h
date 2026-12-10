#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Net::Frame {

// Transport layer: every encrypted message, both directions, rides inside a
// "DF 63" frame: DF 63 | 16 byte IV | AES CBC body | 0..15 random tail.
// The plaintext is u32 sequence + envelope for incoming frames and
// u32 nonce + envelope for outgoing frames.
inline constexpr std::uint8_t kEnvelopeId = 0xDF;
inline constexpr std::uint8_t kTransportMarker = 0x63;
inline constexpr std::uint8_t kCefId = 0xFC;
inline constexpr std::uint8_t kServerCefId = 0xD2;

// Service envelope the rekey routine (+0x16FC70) emits: DF 8C | 0x29 byte
// key exchange blob. It is not encrypted with a key we know, so it stays raw.
inline constexpr std::uint8_t kRekeyId = 0x8C;

struct Outer
{
    const std::uint8_t* iv = nullptr;
    const std::uint8_t* cipher = nullptr;
    std::size_t cipherSize = 0;
    std::size_t tailSize = 0;
};

bool IsFrame(const std::uint8_t* data, std::size_t size);
bool IsHello(const std::uint8_t* data, std::size_t size);
bool ParseOuter(const std::uint8_t* data, std::size_t size, Outer& out);

std::uint32_t ReadLe32(const std::uint8_t* data);
void WriteLe32(std::uint8_t* data, std::uint32_t value);

// Inner layer keys. DF 4E uses the static server pair, DF 19 uses the
// per profile pair that may be supplied through an ini file.
struct InnerKey
{
    std::uint8_t key[16];
    std::uint8_t iv[16];
};

const InnerKey& InnerDf4E();
const InnerKey& InnerDf19();
void SetInnerDf19(const std::uint8_t key[16], const std::uint8_t iv[16]);
bool HasInnerDf19();

struct DecodedInner
{
    bool decrypted = false;
    std::uint8_t subtype = 0;
    std::vector<std::uint8_t> payload;
};

// envelope[0] == 0xDF: unwraps DF 4E / DF 19 bodies when their keys are
// known. envelope[0] == 0xFC and unknown DF subtypes pass through as is.
DecodedInner DecodeEnvelope(const std::uint8_t* envelope, std::size_t size);

// CEF envelopes carry [id][subtype], then either a u32 player id (FC 0E and
// D2 8C) or a u16 length prefixed sender scope such as "local" (FC 10), then
// u16 name length and the name. The sender form stands in for the player.
//
// What follows the name is not uniform across senders:
//  - the live client writes a u16 that counts the message from its first
//    byte through the payload but excludes the name ("header length");
//  - a plain u16 payload length is also accepted when it ends exactly at the
//    buffer end;
//  - some bodies have no length at all and start the msgpack container right
//    after the name.
// Every bound is checked exactly, so a truncated or foreign body is reported
// invalid instead of being half read.
enum class PayloadForm : std::uint8_t
{
    None,
    PlainLength,
    HeaderLength,
};

struct CefMessage
{
    bool valid = false;
    PayloadForm form = PayloadForm::None;
    std::uint8_t subtype = 0;
    std::uint32_t player = 0;
    std::string sender;
    std::string name;
    const std::uint8_t* payload = nullptr;
    std::size_t payloadSize = 0;
};

CefMessage ParseCef(const std::uint8_t* data, std::size_t size);

}

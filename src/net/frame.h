#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Net::Frame {

inline constexpr std::uint8_t kEnvelopeId = 0xDF;
inline constexpr std::uint8_t kTransportMarker = 0x63;
inline constexpr std::uint8_t kCefId = 0xFC;
inline constexpr std::uint8_t kServerCefId = 0xD2;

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

DecodedInner DecodeEnvelope(const std::uint8_t* envelope, std::size_t size);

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

#include "net/frame.h"

#include <cstring>

#include "crypto/aes.h"

namespace Net::Frame {
namespace {

InnerKey MakeKey(const char* asciiKey, const std::uint8_t hexIv[16])
{
    InnerKey result{};
    std::memcpy(result.key, asciiKey, 16);
    std::memcpy(result.iv, hexIv, 16);
    return result;
}

constexpr std::uint8_t kInnerDf4EIv[16] = {
    0x5e, 0x7e, 0xac, 0x4a, 0xe7, 0x67, 0x61, 0x5a,
    0xc8, 0xf5, 0xfc, 0x67, 0x28, 0xd4, 0x3c, 0xaf,
};

InnerKey g_inner4E = MakeKey("66wh8CteeNEokPL0", kInnerDf4EIv);

InnerKey g_inner19 = {};
bool g_has19 = false;

bool TryDecrypt(const InnerKey& context, const std::uint8_t* cipher, std::size_t cipherSize,
                std::vector<std::uint8_t>& out)
{
    const Crypto::Aes aes(context.key, 16);
    std::vector<std::uint8_t> plain(cipherSize);
    Crypto::DecryptCbc(aes, context.iv, cipher, cipherSize, plain.data());

    std::size_t unpadded = 0;
    if (!Crypto::UnpadPkcs7(plain.data(), cipherSize, unpadded))
        return false;
    plain.resize(unpadded);
    out.swap(plain);
    return true;
}

}

bool IsFrame(const std::uint8_t* data, std::size_t size)
{
    return size >= 2 && data[0] == kEnvelopeId && data[1] == kTransportMarker;
}

bool IsHello(const std::uint8_t* data, std::size_t size)
{
    if (!IsFrame(data, size) || size < 5)
        return false;

    const std::uint32_t length = ReadLe32(data + 2) & 0xFFFF;
    if (length < 1 || length > 232 || size != length + 4)
        return false;

    for (std::size_t i = 4; i < size; ++i)
    {
        if (data[i] < '0' || data[i] > '9')
            return false;
    }
    return true;
}

bool ParseOuter(const std::uint8_t* data, std::size_t size, Outer& out)
{
    if (!IsFrame(data, size) || size < 34)
        return false;

    out.iv = data + 2;
    out.cipher = data + 18;
    out.cipherSize = (size - 18) / 16 * 16;
    out.tailSize = size - 18 - out.cipherSize;
    return out.cipherSize >= 16;
}

std::uint32_t ReadLe32(const std::uint8_t* data)
{
    return std::uint32_t(data[0]) | std::uint32_t(data[1]) << 8
         | std::uint32_t(data[2]) << 16 | std::uint32_t(data[3]) << 24;
}

void WriteLe32(std::uint8_t* data, std::uint32_t value)
{
    data[0] = static_cast<std::uint8_t>(value);
    data[1] = static_cast<std::uint8_t>(value >> 8);
    data[2] = static_cast<std::uint8_t>(value >> 16);
    data[3] = static_cast<std::uint8_t>(value >> 24);
}

const InnerKey& InnerDf4E()
{
    return g_inner4E;
}

const InnerKey& InnerDf19()
{
    return g_inner19;
}

void SetInnerDf19(const std::uint8_t key[16], const std::uint8_t iv[16])
{
    std::memcpy(g_inner19.key, key, 16);
    std::memcpy(g_inner19.iv, iv, 16);
    g_has19 = true;
}

bool HasInnerDf19()
{
    return g_has19;
}

DecodedInner DecodeEnvelope(const std::uint8_t* envelope, std::size_t size)
{
    DecodedInner result;
    if (size == 0)
        return result;

    result.subtype = envelope[0];
    if (envelope[0] != kEnvelopeId || size < 2)
    {
        result.payload.assign(envelope, envelope + size);
        return result;
    }

    const std::uint8_t subtype = envelope[1];
    result.subtype = subtype;

    if (subtype == 0x4E && size >= 10)
    {

        const std::uint32_t plainLength = ReadLe32(envelope + 2);
        const std::uint32_t cipherLength = ReadLe32(envelope + 6);
        const std::uint32_t padLength = cipherLength >= plainLength
            ? cipherLength - plainLength : 0;
        if (cipherLength > 0 && cipherLength % 16 == 0 && 10 + cipherLength <= size
            && padLength >= 1 && padLength <= 16)
        {
            if (TryDecrypt(g_inner4E, envelope + 10, cipherLength, result.payload)
                && result.payload.size() == plainLength)
            {
                result.decrypted = true;
                return result;
            }
        }
    }

    if (subtype == 0x19 && HasInnerDf19() && size >= 2 && (size - 2) % 16 == 0)
    {
        if (TryDecrypt(g_inner19, envelope + 2, size - 2, result.payload))
        {
            result.decrypted = true;
            return result;
        }
    }

    result.payload.assign(envelope, envelope + size);
    return result;
}

CefMessage ParseCef(const std::uint8_t* data, std::size_t size)
{
    CefMessage result;
    if (data == nullptr || size < 8)
        return result;

    const bool playerForm = (data[0] == kCefId && data[1] == 0x0E)
                         || (data[0] == kServerCefId && data[1] == 0x8C);
    const bool senderForm = data[0] == kCefId && data[1] == 0x10;
    if (!playerForm && !senderForm)
        return result;

    result.subtype = data[1];
    std::size_t pos = 2;
    if (playerForm)
    {
        result.player = ReadLe32(data + pos);
        pos += 4;
    }
    else
    {
        const std::size_t senderLength = std::size_t(data[pos]) | std::size_t(data[pos + 1]) << 8;
        pos += 2;
        if (senderLength == 0 || senderLength > 24 || pos + senderLength + 2 > size)
            return result;
        result.sender.assign(reinterpret_cast<const char*>(data + pos), senderLength);
        pos += senderLength;
    }

    const std::size_t nameLength = std::size_t(data[pos]) | std::size_t(data[pos + 1]) << 8;
    pos += 2;
    if (nameLength < 4 || pos + nameLength + 2 > size)
        return result;

    result.name.assign(reinterpret_cast<const char*>(data + pos), nameLength);
    pos += nameLength;

    const std::size_t start = pos;
    const std::size_t declared = std::size_t(data[pos]) | std::size_t(data[pos + 1]) << 8;
    pos += 2;
    const std::size_t rest = size - pos;

    if (declared == size - nameLength)
    {

        result.form = PayloadForm::HeaderLength;
        result.payloadSize = rest;
    }
    else if (declared == rest)
    {
        result.form = PayloadForm::PlainLength;
        result.payloadSize = rest;
    }
    else if ((data[start] >= 0x80 && data[start] <= 0x9F)
             || (data[start] >= 0xDC && data[start] <= 0xDF))
    {

        result.form = PayloadForm::None;
        result.payload = data + start;
        result.payloadSize = rest + 2;
        result.valid = true;
        return result;
    }
    else
    {
        return result;
    }

    result.payload = data + pos;
    result.valid = true;
    return result;
}

}

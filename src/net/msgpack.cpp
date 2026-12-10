#include "net/msgpack.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace Net::MsgPack {
namespace {

constexpr int kMaxDepth = 12;
constexpr std::size_t kMaxOutput = 2048;
constexpr std::size_t kMaxString = 160;

// Windows-1251 for 0x80..0xBF. The game ships its UI text in that codepage,
// so escaping every byte above 0x7F turned whole dialogues into \xNN noise.
constexpr std::uint16_t kCp1251[0x40] = {
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021,
    0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
    0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x0098, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
    0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7,
    0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
    0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7,
    0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x00BF,
};

class Reader
{
public:
    Reader(const std::uint8_t* data, std::size_t size)
        : data_(data), size_(size) {}

    bool Byte(std::uint8_t& value)
    {
        if (offset_ >= size_)
            return false;
        value = data_[offset_++];
        return true;
    }

    bool Take(std::size_t count, const std::uint8_t*& out)
    {
        if (count > size_ - offset_)
            return false;
        out = data_ + offset_;
        offset_ += count;
        return true;
    }

    std::size_t Offset() const { return offset_; }

    // msgpack numbers are big endian, unlike the game's own little endian
    // envelopes. Reading them the other way round silently turns every wide
    // integer and float into a plausible looking but wrong value.
    bool U16(std::uint16_t& value)
    {
        const std::uint8_t* raw = nullptr;
        return Take(2, raw)
            && (value = static_cast<std::uint16_t>(raw[0] << 8 | raw[1]), true);
    }

    bool U32(std::uint32_t& value)
    {
        const std::uint8_t* raw = nullptr;
        return Take(4, raw)
            && (value = std::uint32_t(raw[0]) << 24 | std::uint32_t(raw[1]) << 16
                     | std::uint32_t(raw[2]) << 8 | raw[3], true);
    }

    bool U64(std::uint64_t& value)
    {
        const std::uint8_t* raw = nullptr;
        if (!Take(8, raw))
            return false;
        value = 0;
        for (int i = 0; i < 8; ++i)
            value = value << 8 | raw[i];
        return true;
    }

private:
    const std::uint8_t* data_;
    std::size_t size_;
    std::size_t offset_ = 0;
};

// Bounded text sink. Once the budget is spent, content is dropped but the
// caller can still force punctuation through, so a cut value keeps balanced
// brackets and names how much was left out instead of ending in stale keys.
class Writer
{
public:
    explicit Writer(std::string& out) : out_(out) {}

    void Text(const char* text)
    {
        if (!live_)
            return;
        const std::size_t length = std::strlen(text);
        if (used_ + length > kMaxOutput)
        {
            live_ = false;
            truncated_ = true;
            return;
        }
        out_ += text;
        used_ += length;
    }

    void Char(char value)
    {
        const char text[2] = {value, '\0'};
        Text(text);
    }

    void Force(const char* text) { out_ += text; }
    void ForceChar(char value) { out_ += value; }

    bool live() const { return live_; }
    bool truncated() const { return truncated_; }

private:
    std::string& out_;
    std::size_t used_ = 0;
    bool live_ = true;
    bool truncated_ = false;
};

bool ValidUtf8(const std::uint8_t* data, std::size_t size)
{
    for (std::size_t i = 0; i < size;)
    {
        const std::uint8_t lead = data[i];
        if (lead < 0x80)
        {
            ++i;
            continue;
        }
        std::size_t extra = 0;
        if ((lead & 0xE0) == 0xC0)
            extra = 1;
        else if ((lead & 0xF0) == 0xE0)
            extra = 2;
        else if ((lead & 0xF8) == 0xF0)
            extra = 3;
        else
            return false;
        if (i + extra >= size)
            return false;
        for (std::size_t k = 1; k <= extra; ++k)
            if ((data[i + k] & 0xC0) != 0x80)
                return false;
        i += extra + 1;
    }
    return true;
}

void AppendCodepoint(Writer& out, std::uint32_t code)
{
    char text[4] = {};
    std::size_t length = 0;
    if (code < 0x80)
    {
        text[length++] = static_cast<char>(code);
    }
    else if (code < 0x800)
    {
        text[length++] = static_cast<char>(0xC0 | (code >> 6));
        text[length++] = static_cast<char>(0x80 | (code & 0x3F));
    }
    else
    {
        text[length++] = static_cast<char>(0xE0 | (code >> 12));
        text[length++] = static_cast<char>(0x80 | ((code >> 6) & 0x3F));
        text[length++] = static_cast<char>(0x80 | (code & 0x3F));
    }
    text[length] = '\0';
    out.Text(text);
}

void AppendByte(Writer& out, std::uint8_t value)
{
    char text[8];
    std::snprintf(text, sizeof(text), "\\x%02X", value);
    out.Text(text);
}

void AppendString(Writer& out, const char* data, std::size_t size)
{
    // Strings are supposed to be UTF-8, the game writes cp1251. Only decode
    // when the bytes are not valid UTF-8, so genuine UTF-8 passes unchanged.
    const bool utf8 = ValidUtf8(reinterpret_cast<const std::uint8_t*>(data), size);

    out.Char('"');
    const std::size_t limit = size < kMaxString ? size : kMaxString;
    for (std::size_t i = 0; i < limit; ++i)
    {
        const std::uint8_t c = static_cast<std::uint8_t>(data[i]);
        if (c == '"')
            out.Text("\\\"");
        else if (c == '\\')
            out.Text("\\\\");
        else if (c == '\n')
            out.Text("\\n");
        else if (c == '\r')
            out.Text("\\r");
        else if (c == '\t')
            out.Text("\\t");
        else if (c >= 0x20 && c < 0x7F)
            out.Char(static_cast<char>(c));
        else if (utf8)
            out.Char(static_cast<char>(c));
        else if (c >= 0xC0)
            AppendCodepoint(out, 0x0410 + (c - 0xC0));
        else if (c >= 0x80)
            AppendCodepoint(out, kCp1251[c - 0x80]);
        else
            AppendByte(out, c);
    }
    if (limit < size)
        out.Text("...");
    out.Char('"');
}

// Marks the spot where the budget ran out and how many entries were skipped,
// so a truncated container still reads as data rather than a dangling key.
void CutTail(Writer& out, bool separated, std::uint32_t remaining)
{
    char note[40];
    std::snprintf(note, sizeof(note), "%s\xE2\x80\xA6 %u more", separated ? ", " : "", remaining);
    out.Force(note);
}

bool FormatValue(Reader& reader, int depth, Writer& out);

bool FormatArray(Reader& reader, int depth, std::uint32_t count, Writer& out)
{
    out.Char('[');
    std::uint32_t index = 0;
    while (index < count && out.live())
    {
        if (index != 0)
            out.Text(", ");
        if (!FormatValue(reader, depth + 1, out))
            return false;
        ++index;
    }
    if (index < count)
    {
        const std::uint32_t remaining = count - index;
        const bool separated = index != 0;
        for (; index < count; ++index)
            if (!FormatValue(reader, depth + 1, out))
                return false;
        CutTail(out, separated, remaining);
    }
    out.ForceChar(']');
    return true;
}

bool FormatMap(Reader& reader, int depth, std::uint32_t count, Writer& out)
{
    out.Char('{');
    std::uint32_t index = 0;
    while (index < count && out.live())
    {
        if (index != 0)
            out.Text(", ");
        if (!FormatValue(reader, depth + 1, out))
            return false;
        out.Text(": ");
        if (!FormatValue(reader, depth + 1, out))
            return false;
        ++index;
    }
    if (index < count)
    {
        const std::uint32_t remaining = count - index;
        const bool separated = index != 0;
        for (; index < count; ++index)
        {
            if (!FormatValue(reader, depth + 1, out))
                return false;
            if (!FormatValue(reader, depth + 1, out))
                return false;
        }
        CutTail(out, separated, remaining);
    }
    out.ForceChar('}');
    return true;
}

bool FormatHeader(Reader& reader, int depth, std::uint8_t marker, Writer& out)
{
    if (depth > kMaxDepth)
        return false;

    if (marker <= 0x7F)
    {
        char text[16];
        std::snprintf(text, sizeof(text), "%u", marker);
        out.Text(text);
        return true;
    }
    if (marker >= 0xE0)
    {
        char text[16];
        std::snprintf(text, sizeof(text), "%d", static_cast<int>(marker) - 0x100);
        out.Text(text);
        return true;
    }

    if (marker >= 0x80 && marker <= 0x8F)
        return FormatMap(reader, depth, marker & 0x0F, out);
    if (marker >= 0x90 && marker <= 0x9F)
        return FormatArray(reader, depth, marker & 0x0F, out);
    if (marker >= 0xA0 && marker <= 0xBF)
    {
        const std::uint8_t count = static_cast<std::uint8_t>(marker & 0x1F);
        const std::uint8_t* raw = nullptr;
        return reader.Take(count, raw)
            && (AppendString(out, reinterpret_cast<const char*>(raw), count), true);
    }

    switch (marker)
    {
    case 0xC0: out.Text("nil"); return true;
    case 0xC1: return false;
    case 0xC2: out.Text("false"); return true;
    case 0xC3: out.Text("true"); return true;
    default: break;
    }

    if (marker >= 0xC4 && marker <= 0xC6)
    {
        std::uint32_t count = 0;
        if (marker == 0xC4)
        {
            std::uint8_t small = 0;
            if (!reader.Byte(small))
                return false;
            count = small;
        }
        else if (marker == 0xC5)
        {
            std::uint16_t wide = 0;
            if (!reader.U16(wide))
                return false;
            count = wide;
        }
        else if (!reader.U32(count))
        {
            return false;
        }

        const std::uint8_t* raw = nullptr;
        if (!reader.Take(count, raw))
            return false;
        out.ForceChar('<');
        AppendString(out, reinterpret_cast<const char*>(raw), count);
        out.ForceChar('>');
        return true;
    }

    if (marker >= 0xCA && marker <= 0xCB)
    {
        std::uint64_t bits = 0;
        if (marker == 0xCA)
        {
            std::uint32_t raw = 0;
            if (!reader.U32(raw))
                return false;
            float value = 0;
            std::memcpy(&value, &raw, sizeof(value));
            char text[32];
            std::snprintf(text, sizeof(text), "%.6g", value);
            out.Text(text);
            return true;
        }
        if (!reader.U64(bits))
            return false;
        double value = 0;
        std::memcpy(&value, &bits, sizeof(value));
        char text[40];
        std::snprintf(text, sizeof(text), "%.9g", value);
        out.Text(text);
        return true;
    }

    if (marker >= 0xCC && marker <= 0xCF)
    {
        std::uint64_t value = 0;
        if (marker == 0xCC)
        {
            std::uint8_t raw = 0;
            if (!reader.Byte(raw))
                return false;
            value = raw;
        }
        else if (marker == 0xCD)
        {
            std::uint16_t raw = 0;
            if (!reader.U16(raw))
                return false;
            value = raw;
        }
        else if (marker == 0xCE)
        {
            std::uint32_t raw = 0;
            if (!reader.U32(raw))
                return false;
            value = raw;
        }
        else if (!reader.U64(value))
        {
            return false;
        }
        char text[24];
        std::snprintf(text, sizeof(text), "%llu", static_cast<unsigned long long>(value));
        out.Text(text);
        return true;
    }

    if (marker >= 0xD0 && marker <= 0xD3)
    {
        std::uint64_t raw = 0;
        int width = marker == 0xD0 ? 1 : marker == 0xD1 ? 2 : marker == 0xD2 ? 4 : 8;
        if (width == 1)
        {
            std::uint8_t byte = 0;
            if (!reader.Byte(byte))
                return false;
            raw = byte;
        }
        else if (width == 2)
        {
            std::uint16_t wide = 0;
            if (!reader.U16(wide))
                return false;
            raw = wide;
        }
        else if (width == 4)
        {
            std::uint32_t word = 0;
            if (!reader.U32(word))
                return false;
            raw = word;
        }
        else if (!reader.U64(raw))
        {
            return false;
        }

        std::int64_t value = 0;
        if (width == 1) value = static_cast<std::int8_t>(raw);
        else if (width == 2) value = static_cast<std::int16_t>(raw);
        else if (width == 4) value = static_cast<std::int32_t>(raw);
        else value = static_cast<std::int64_t>(raw);
        char text[24];
        std::snprintf(text, sizeof(text), "%lld", static_cast<long long>(value));
        out.Text(text);
        return true;
    }

    if (marker >= 0xD9 && marker <= 0xDB)
    {
        std::uint32_t count = 0;
        if (marker == 0xD9)
        {
            std::uint8_t small = 0;
            if (!reader.Byte(small))
                return false;
            count = small;
        }
        else if (marker == 0xDA)
        {
            std::uint16_t wide = 0;
            if (!reader.U16(wide))
                return false;
            count = wide;
        }
        else if (!reader.U32(count))
        {
            return false;
        }

        const std::uint8_t* raw = nullptr;
        return reader.Take(count, raw)
            && (AppendString(out, reinterpret_cast<const char*>(raw), count), true);
    }

    if (marker == 0xDC || marker == 0xDD)
    {
        std::uint32_t count = 0;
        if (marker == 0xDC)
        {
            std::uint16_t wide = 0;
            if (!reader.U16(wide))
                return false;
            count = wide;
        }
        else if (!reader.U32(count))
        {
            return false;
        }
        return FormatArray(reader, depth, count, out);
    }

    if (marker == 0xDE || marker == 0xDF)
    {
        std::uint32_t count = 0;
        if (marker == 0xDE)
        {
            std::uint16_t wide = 0;
            if (!reader.U16(wide))
                return false;
            count = wide;
        }
        else if (!reader.U32(count))
        {
            return false;
        }
        return FormatMap(reader, depth, count, out);
    }

    return false;
}

bool FormatValue(Reader& reader, int depth, Writer& out)
{
    std::uint8_t marker = 0;
    return reader.Byte(marker) && FormatHeader(reader, depth, marker, out);
}

}

bool Format(const std::uint8_t* data, std::size_t size, std::string& out)
{
    Reader reader(data, size);
    Writer writer(out);
    if (!FormatValue(reader, 0, writer))
        return false;

    // Trailing bytes mean this was not a standalone msgpack value.
    std::uint8_t ignored = 0;
    if (reader.Byte(ignored))
        return false;

    if (writer.truncated())
    {
        char note[48];
        std::snprintf(note, sizeof(note), "  [cut at %zu of %zu bytes]",
                      reader.Offset(), size);
        writer.Force(note);
    }
    return true;
}

}

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Net::Spoof {

// Generates and keeps the fake identity of the five fingerprint packets: the
// hardware list (type 0x00), the monitor list (0x04), the system summary
// (0x09), the two filler fields (0x0D) and the launcher token (0x0F).
//
// All five carry the same shape: a 5 byte header (01 10 <type> <count>
// <flags>), then per field a u16 length and the value; type 0x0F appends its
// second value without a length. Every generated value has exactly the length
// of the live one, so the rebuilt frame keeps its size and can be written back
// into the internal packet buffer in place.
//
// The values live in `amazing_spoof.json` next to the DLL. A missing file is
// generated, an existing one is used only while every value matches the live
// packet (length, charset, envelope shape and difference from the real value);
// otherwise it is deleted, regenerated and written again before sending.
bool Init(const std::string& dllDirectory);
bool Enabled();

std::string Path();
bool Reload();
unsigned Replacements();
unsigned Regenerations();

// True when `payload` is one of the five packets. The payload is the decrypted
// DF 4E / DF 19 body; its field values are replaced in place and both the
// original and the replacement are printed to the console.
bool Rewrite(std::vector<std::uint8_t>& payload);

// The greeting leaves before the identity packets and carries a 50 byte token
// under the DF 19 profile key. It starts with eight bytes, then the same
// 40 character lower case hardware id as the 0x04 field at offset 8, then two
// raw marker bytes: the first sits between 0x55 and 0x65 depending on the
// build, the second is at most 0x10. Only the id is replaced, so the token
// keeps its length and the frame keeps its size.
bool RewriteDf19Token(std::vector<std::uint8_t>& token);

// Random bytes for the fresh outer IV, same generator as the values.
void RandomBytes(std::uint8_t* out, std::size_t size);

// SHA1 of the exact three values the client concatenates for its hardware id:
// the 0x00 UUID, CPUID and PCI path. The 0x04 hardware hash must equal this
// lower case hex digest, otherwise the server bans the session as inconsistent.
std::string DerivedHwid(const std::string& uuid, const std::string& cpuid,
                        const std::string& pnpDevice);

} // namespace Net::Spoof

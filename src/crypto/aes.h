#pragma once

#include <cstddef>
#include <cstdint>

namespace Crypto {

// Minimal AES block cipher for the two key sizes the protocol uses:
// AES-128 for the session key (incoming frames) and AES-256 for the
// HMAC derived key (outgoing frames). Both directions: an incoming frame is
// only read, an outgoing one is rebuilt and has to be encrypted again.
class Aes
{
public:
    static constexpr std::size_t kBlock = 16;

    // keySize is either 16 or 32 bytes; anything else constructs a dead cipher.
    Aes(const std::uint8_t* key, std::size_t keySize);

    void DecryptBlock(const std::uint8_t input[kBlock], std::uint8_t output[kBlock]) const;
    void EncryptBlock(const std::uint8_t input[kBlock], std::uint8_t output[kBlock]) const;

private:
    std::uint32_t roundKeys_[60];
    int rounds_;
};

// Decrypts a CBC stream in place of `output`; `size` must be a multiple of 16.
void DecryptCbc(const Aes& aes, const std::uint8_t iv[16],
                const std::uint8_t* input, std::size_t size, std::uint8_t* output);

// Encrypts a CBC stream in place of `output`; `size` must be a multiple of 16
// and already carry its PKCS#7 trailer.
void EncryptCbc(const Aes& aes, const std::uint8_t iv[16],
                const std::uint8_t* input, std::size_t size, std::uint8_t* output);

// Length PKCS#7 padding adds, i.e. the cipher size of a `size` byte plaintext.
std::size_t PaddedSize(std::size_t size);

// Appends a PKCS#7 trailer to a plaintext of `size` bytes in a buffer with
// room for `size + 16`; returns the padded length or 0 on a short buffer.
std::size_t PadPkcs7(std::uint8_t* data, std::size_t size, std::size_t capacity);

// Validates a PKCS#7 trailer and reports the unpadded length.
bool UnpadPkcs7(const std::uint8_t* data, std::size_t size, std::size_t& unpaddedSize);

}

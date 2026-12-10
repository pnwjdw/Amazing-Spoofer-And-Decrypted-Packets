#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace Net::Session {

// Recovers the packet_encryption object address from its lazy init stub and
// keeps it read only. The session key itself is then read straight from the
// fixed key field of the class (see kKeyOffset in the implementation); the
// object scan is only a fallback.
bool ResolveGlobal();

// True once at least one candidate object address is known.
bool Constructed();

// Feeds an incoming DF 63 frame to the key acquisition. The key field of
// every class shaped object is tried first; only if that fails are all 16
// byte windows of the object (and of the buffers it points at) scanned. The
// last offered frame is remembered so the probe can be retried later, for
// example when the key was not written yet at the first frame.
enum class Calibration
{
    Pending,   // nothing usable seen yet
    Refining,  // several candidates still alive, offer more frames
    Locked,    // single candidate survived, key is final
};

Calibration OfferIncomingFrame(const std::uint8_t* frame, std::size_t size);

// Offers a captured outgoing frame. Before the lock the frame calibrates too:
// the key is proven through the derived AES-256 and the nonce counter, so a
// session where only the client sends still locks. `nonce` receives the
// proven counter when this call returned Locked. While locked a frame only
// watches the key field for a rotation.
Calibration OfferOutgoingFrame(const std::uint8_t* frame, std::size_t size,
                               std::uint32_t& nonce);

// Re-offers the last remembered frame; safe to call from any thread.
Calibration RetryCalibration();

bool Locked();

// Drops the calibration so the next encrypted frame re-scans. Used after a
// streak of failed decryptions (for example a re-key written elsewhere).
void Invalidate();

void Key(std::uint8_t out[16]);
std::uintptr_t KeyBase();
std::size_t KeyOffset();

// The fixed key field inside the object that the probe reads first.
std::size_t KeyFieldOffset();

// Diagnostics: how many candidate objects the pattern found and how many
// of them currently pass the constructed (guard set) check.
std::size_t SlotCount();
std::size_t SingletonCount();
std::size_t CandidateCount();

// How many in place key rotations were picked up since the lock.
unsigned Rotations();

// Milliseconds since the object's rekey stamp (+0x108) was written, or -1 if
// no locked object can be read. A value that keeps growing across the 25 s
// threshold while traffic flows means the expiry timer is not reaching the
// routine (or bails out), which is the difference between "server driven" and
// "timer driven" rotation.
long long RekeyTickAge();

// How many times the stamp above changed while frames were flowing. Comparing
// it with the frame count tells what actually maintains the field: one change
// per frame means the stamp is "time of the last crypto operation" and the
// 25 s idle check can hardly ever come due, while a rare change would mean a
// real re-key timer.
unsigned RekeyStampChanges();

// Diagnostics for the fixed key field: how many constructed objects carry
// the class fingerprint, plus a one line dump of their ready byte and key.
std::size_t ShapedCount();
std::string ShapedSummary();

}

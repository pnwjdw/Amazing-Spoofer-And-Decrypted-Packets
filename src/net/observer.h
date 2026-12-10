#pragma once

#include <cstddef>
#include <string>

namespace Net {

// Attaches the packet observer to the live RakClient of azmp.dll.
// Returns false while the interface is not ready yet; callers may retry.
bool AttachObserver();

// Diagnostics for the bootstrap monitor: how much traffic the observer
// actually sees after the attach.
std::size_t PacketsSeen();
std::size_t FramesSeen();
std::size_t OutgoingSeen();

// Top first bytes of the incoming packets since the previous call, for the
// monitor: shows whether DF 63 frames appear at all or what else arrives.
std::string IncomingSummary();

}

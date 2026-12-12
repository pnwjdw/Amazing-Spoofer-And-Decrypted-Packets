#pragma once

#include <cstddef>
#include <string>

namespace Net {

bool AttachObserver();

std::size_t PacketsSeen();
std::size_t FramesSeen();
std::size_t OutgoingSeen();

std::string IncomingSummary();

}

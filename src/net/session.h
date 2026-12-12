#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace Net::Session {

bool ResolveGlobal();

bool Constructed();

enum class Calibration
{
    Pending,
    Refining,
    Locked,
};

Calibration OfferIncomingFrame(const std::uint8_t* frame, std::size_t size);

Calibration OfferOutgoingFrame(const std::uint8_t* frame, std::size_t size,
                               std::uint32_t& nonce);

Calibration RetryCalibration();

bool Locked();

void Invalidate();

void Key(std::uint8_t out[16]);
std::uintptr_t KeyBase();
std::size_t KeyOffset();

std::size_t KeyFieldOffset();

std::size_t SlotCount();
std::size_t SingletonCount();
std::size_t CandidateCount();

unsigned Rotations();

long long RekeyTickAge();

unsigned RekeyStampChanges();

std::size_t ShapedCount();
std::string ShapedSummary();

}

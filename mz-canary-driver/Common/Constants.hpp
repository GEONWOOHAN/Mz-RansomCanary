#pragma once

//
// Constants.hpp
// IOCTL codes and device/port name strings shared by kernel and usermode.
//

#include <cstdint>

namespace Comms::Ioctl
{
    inline constexpr std::uint32_t SetActivityEvent = 0x801;
}

#define DEVICE_NAME          "MinifilterDriver"
#define DEVICE_NAME_WIDE     L"MinifilterDriver"
#define PORT_PATH            "\\" DEVICE_NAME
#define PORT_PATH_WIDE       L"\\" DEVICE_NAME_WIDE
#define DEVICE_PATH_WIDE     L"\\Device\\" DEVICE_NAME_WIDE
#define DOS_DEVICE_PATH_WIDE L"\\??\\" DEVICE_NAME_WIDE

#pragma once
#include <string>
#include <cstdint>

namespace PhoneUi
{
    struct Insets { double left, top, right, bottom; };

    // UseVisible may already have reserved some or all of the system bars.
    // Clamp each axis to the space still missing in the unpadded root.
    inline Insets SafeArea(double width, double height, double x, double y,
                           double visibleWidth, double visibleHeight)
    {
        if (width <= 0 || height <= 0 || visibleWidth <= 0 || visibleHeight <= 0) return {};
        const auto dx = width > visibleWidth ? width - visibleWidth : 0;
        const auto dy = height > visibleHeight ? height - visibleHeight : 0;
        const auto left = x < 0 ? 0 : (x > dx ? dx : x);
        const auto top = y < 0 ? 0 : (y > dy ? dy : y);
        return {left, top, dx - left, dy - top};
    }

    // Fold ASCII for hostnames without changing non-Latin node names.
    inline std::wstring SearchKey(std::wstring text)
    {
        for (auto &ch : text)
            if (ch >= L'A' && ch <= L'Z') ch += L'a' - L'A';
        return text;
    }

    inline uint64_t Rate(uint64_t current, uint64_t previous, int64_t milliseconds)
    {
        if (milliseconds <= 0 || milliseconds > 3000 || current <= previous) return 0;
        return static_cast<uint64_t>((current - previous) * 1000.0 / milliseconds);
    }
}

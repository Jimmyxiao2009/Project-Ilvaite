#pragma once
#include <string>
#include <cstdint>

namespace PhoneUi
{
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

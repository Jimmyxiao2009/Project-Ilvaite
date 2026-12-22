#pragma once
#include <cstdint>

namespace PhoneUi
{
    // Dispatcher-owned state. A command invalidates an older snapshot, even if
    // the socket returns its data after the command has been acknowledged.
    struct Session
    {
        uint64_t generation{}, revision{};
        unsigned commands{}, ticks{};
        bool polling{}, connected{};

        void Reset()
        {
            ++generation;
            revision = commands = ticks = 0;
            polling = connected = false;
        }
        bool Busy() const { return polling || commands != 0; }
        bool TimedOut() { return Busy() && ++ticks >= 10; }
        void BeginCommand()
        {
            if (!Busy()) ticks = 0;
            ++commands;
            ++revision;
        }
        bool CanApply(uint64_t epoch, uint64_t snapshot) const
        {
            return epoch == generation && snapshot == revision && !commands;
        }
    };
}

#pragma once
#include <cstdint>

namespace PhoneUi
{
    // Page state only. Never infer the OS tunnel state from a control socket.
    struct Home
    {
        enum class View { Profiles, Starting, Stopping, Overview };
        View view{View::Profiles};
        uint64_t operation{};
        unsigned failures{};
        bool active{};

        bool Pending() const { return view == View::Starting || view == View::Stopping; }
        void Enter()
        {
            active = true;
            if (!Pending()) view = View::Profiles;
            failures = 0;
        }
        void Leave() { active = false; }
        uint64_t Begin(bool connect)
        {
            view = connect ? View::Starting : View::Stopping;
            failures = 0;
            return ++operation;
        }
        bool Finish(uint64_t id, bool ok)
        {
            if (operation != id || !Pending()) return false;
            const bool overview = (view == View::Starting) == ok;
            view = overview ? View::Overview : View::Profiles;
            return active;
        }
        void Cancel()
        {
            ++operation;
            view = View::Profiles;
        }
        bool CoreReady()
        {
            failures = 0;
            if (!active || view != View::Profiles) return false;
            view = View::Overview;
            return true;
        }
        bool CoreFailed()
        {
            if (view == View::Overview && ++failures < 3) return true;
            if (view == View::Overview) view = View::Profiles;
            return false;
        }
    };
}

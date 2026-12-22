#include <cassert>
#include "../YtFlowApp/PhoneStatus.h"

int main()
{
    using Home = PhoneUi::Home;
    using View = Home::View;
    Home home;
    for (int i = 0; i < 1000; ++i)
    {
        home.Enter();
        assert(home.active && home.view == View::Profiles && !home.Pending());
        assert(!home.CoreFailed() && home.view == View::Profiles);
        auto id = home.Begin(true);
        assert(home.Pending() && home.view == View::Starting && !home.CoreReady());
        home.Cancel();
        assert(!home.Finish(id, true) && home.view == View::Profiles);
        id = home.Begin(true);
        assert(home.Finish(id, false) && home.view == View::Profiles);
        id = home.Begin(true);
        assert(home.Finish(id, true) && home.view == View::Overview);
        assert(!home.Finish(id, true) && !home.CoreReady());
        assert(home.CoreFailed() && home.CoreFailed());
        assert(!home.CoreReady() && home.failures == 0);
        id = home.Begin(false);
        assert(home.view == View::Stopping && !home.CoreReady());
        assert(home.Finish(id, true) && home.view == View::Profiles);
        assert(home.CoreReady() && home.view == View::Overview);
        id = home.Begin(false);
        assert(home.Finish(id, false) && home.view == View::Overview);
        assert(home.CoreFailed() && home.CoreFailed() && !home.CoreFailed());
        assert(home.view == View::Profiles);
        id = home.Begin(true);
        home.Leave();
        assert(!home.Finish(id, true) && !home.CoreReady());
        home.Enter();
        assert(home.view == View::Profiles);
        home.Leave();
    }
}

#include "../YtFlowApp/PhoneUi.h"
#include <cassert>
#include "../YtFlowApp/PhoneSession.h"

int main()
{
    using namespace PhoneUi;
    Session rpc;
    for (int i = 0; i < 1000; ++i)
    {
        const auto epoch = rpc.generation;
        const auto revision = rpc.revision;
        assert(rpc.CanApply(epoch, revision));
        rpc.polling = true;
        rpc.BeginCommand();
        assert(!rpc.CanApply(epoch, revision));
        --rpc.commands;
        assert(!rpc.CanApply(epoch, revision));
        for (int tick = 0; tick < 9; ++tick) assert(!rpc.TimedOut());
        assert(rpc.TimedOut());
        rpc.Reset();
        assert(!rpc.Busy() && !rpc.connected && !rpc.CanApply(epoch, revision));
    }
    for (int w : {320, 360, 384, 414})
    {
        auto bars = SafeArea(w, 640, 0, 24, w, 568);
        assert(bars.top == 24 && bars.bottom == 48);
        assert(SafeArea(w, 568, 0, 24, w, 568).top == 0);
        assert(SafeArea(w, 568, 0, 24, w, 568).bottom == 0);
        assert(SafeArea(w, 640, 0, 24, w, 616).bottom == 0);
        assert(SafeArea(w, 616, 0, 0, w, 568).bottom == 48);
        assert(SafeArea(640, w, 48, 0, 592, w).left == 48);
        assert(SafeArea(640, w, 0, 0, 592, w).right == 48);
        assert(SafeArea(w, 640, 0, 0, 0, 0).bottom == 0);
    }

    auto key = SearchKey(L"香港 HK-02\nOffice");
    assert(key.find(SearchKey(L"HK-02")) != std::wstring::npos);
    assert(key.find(SearchKey(L"香港")) == 0);
    assert(key.find(SearchKey(L"OFFICE")) != std::wstring::npos);
    assert(key.find(L"hk-03") == std::wstring::npos);
    assert(key.find(L"") == 0);

    assert(Rate(1500, 500, 1000) == 1000);
    assert(Rate(1500, 500, 1250) == 800);
    assert(Rate(1000, 500, 500) == 1000);
    assert(Rate(500, 500, 1000) == 0);
    assert(Rate(500, 1000, 1000) == 0);
    assert(Rate(500, 0, 0) == 0);
    assert(Rate(500, 0, 3001) == 0);
}

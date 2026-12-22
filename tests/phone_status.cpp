#include <cassert>
#include <optional>
#include <vector>
#include <rxcpp/rx.hpp>
#include "../YtFlowApp/PhoneStatus.h"

int main()
{
    enum State { off, starting, on, stopping };
    using Sample = std::optional<State>;
    rxcpp::subjects::subject<Sample> source;
    auto output = source.get_subscriber();
    rxcpp::observable<Sample> shared = source.get_observable().publish().ref_count();
    // Reproduce the 2.0.0.1 ordering. The shell gets the first sample while
    // Home reads the DB, then unchanged polls never reach the second listener.
    auto old = shared.distinct_until_changed().publish().ref_count();
    int shellEvents = 0, homeEvents = 0;
    auto oldShell = old.subscribe([&](Sample) { ++shellEvents; });
    output.on_next(Sample{off});
    auto oldPage = old.subscribe([&](Sample) { ++homeEvents; });
    for (int i=0; i<100; ++i) output.on_next(Sample{off});
    assert(shellEvents == 1 && homeEvents == 0);

    std::vector<Sample> shell, home;
    auto menu = PhoneUi::WatchStatus(shared, Sample{off}).subscribe([&](Sample v){ shell.push_back(v); });
    output.on_next(Sample{off});
    auto open = [&](Sample snapshot) {
        return PhoneUi::WatchStatus(shared, snapshot).subscribe([&](Sample v){ home.push_back(v); });
    };
    auto page = open(off);
    assert(home.size() == 1 && home.back() == off);
    for (int i=0; i<100; ++i) output.on_next(Sample{off});
    assert(home.size() == 1 && shell.size() == 1);
    output.on_next(Sample{starting});
    page.unsubscribe();
    output.on_next(Sample{on});
    assert(home.back() == starting);
    page = open(on);
    assert(home.back() == on && home.size() == 3);
    output.on_next(Sample{stopping});
    page.unsubscribe();
    page = open(stopping);
    assert(home.back() == stopping && home.size() == 5);
    output.on_next(Sample{off});
    page.unsubscribe();
    page = open(std::nullopt);
    assert(!home.back() && home.size() == 7);
    output.on_next(Sample{off});
    assert(home.back() == off && home.size() == 8);
    page.unsubscribe();
    for (int i=0; i<1000; ++i)
    {
        auto const count = home.size();
        auto active = (i % 2) ? on : off;
        output.on_next(Sample{active});
        auto visit = open(active);
        output.on_next(Sample{active});
        visit.unsubscribe();
        assert(home.size() == count + 1 && home.back() == active);
    }
    menu.unsubscribe();
    oldShell.unsubscribe();
    oldPage.unsubscribe();
}

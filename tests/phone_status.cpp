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
    menu.unsubscribe();
    page.unsubscribe();
}

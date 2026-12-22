#pragma once

namespace PhoneUi
{
    // Both snapshot and subsequent samples come from the UI dispatcher.
    // Each page must receive its first value even if the shell saw it already.
    template<class Stream, class Sample>
    auto WatchStatus(Stream changes, Sample current)
    {
        return changes.start_with(current).distinct_until_changed();
    }
}

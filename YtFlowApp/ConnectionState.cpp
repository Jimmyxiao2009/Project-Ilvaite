#include "pch.h"
#include "ConnectionState.h"
#include <cwctype>

namespace winrt::YtFlowApp::implementation
{
    IAsyncOperation<VpnPlugInProfile> ConnectionState::GetInstalledVpnProfile()
    {
        const auto &profiles = co_await Agent().GetProfilesAsync();
        for (const auto &profile : profiles)
        {
            const auto &profileName = profile.ProfileName();
            if (profileName.size() != PROFILE_NAME.size())
            {
                continue;
            }
            for (hstring::size_type i = 0; i < PROFILE_NAME.size(); i++)
            {
                auto ch = profileName[i];
                if (std::towlower(ch) != PROFILE_NAME[i])
                {
                    goto BREAK2;
                }
            }
            co_return profile.try_as<VpnPlugInProfile>();
        BREAK2:
            continue;
        }
        co_return nullptr;
    }
}

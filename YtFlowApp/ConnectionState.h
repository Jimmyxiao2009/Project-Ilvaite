#pragma once
#include <string_view>

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Networking::Vpn;

namespace winrt::YtFlowApp::implementation
{
    constexpr std::wstring_view PROFILE_NAME = L"ilvaite auto";
    struct ConnectionState
    {
        static IAsyncOperation<VpnPlugInProfile> GetInstalledVpnProfile();
        static VpnManagementAgent const &Agent()
        {
            static VpnManagementAgent agent;
            return agent;
        }
    };
}

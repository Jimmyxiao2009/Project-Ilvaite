#pragma once

#include <rxcpp/rx.hpp>

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Networking::Vpn;

namespace winrt::YtFlowApp::implementation
{
    enum class ConnectionStatus
    {
        Disconnected,
        Connecting,
        Connected,
        Disconnecting,
    };
    // Use small cases for easier comparisons.
    constexpr std::wstring_view PROFILE_NAME = L"ilvaite auto";
    struct ConnectionState
    {
        ConnectionState(VpnPlugInProfile profile);
        ConnectionState(ConnectionState const &) = delete;
        ConnectionState(ConnectionState &&) = default;
        ConnectionState &operator=(ConnectionState const &) = delete;

        static IAsyncOperation<VpnPlugInProfile> GetInstalledVpnProfile();

        static std::optional<ConnectionState> Instance;
        static inline VpnManagementAgent Agent{};

        rxcpp::observable<VpnManagementConnectionStatus> ConnectStatusChange$;
        rxcpp::subjects::subject<VpnManagementConnectionStatus> ManualManagement$;

        IAsyncOperation<VpnManagementErrorStatus> Connect();
        IAsyncOperation<VpnManagementErrorStatus> Disconnect();

      private:
        VpnPlugInProfile m_profile;
        uint64_t m_operation{};
        bool m_changing{};
        void Finish(uint64_t operation, VpnManagementConnectionStatus fallback, bool success);
    };
}

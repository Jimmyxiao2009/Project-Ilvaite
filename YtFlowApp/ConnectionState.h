#pragma once

#include <rxcpp/rx.hpp>
#include <optional>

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

        using Sample = std::optional<VpnManagementConnectionStatus>;
        rxcpp::observable<Sample> Watch();

        IAsyncOperation<VpnManagementErrorStatus> Connect();
        IAsyncOperation<VpnManagementErrorStatus> Disconnect();

      private:
        VpnPlugInProfile m_profile;
        uint64_t m_operation{};
        Sample m_changing;
        Sample Snapshot() const;
        rxcpp::observable<Sample> m_changes;
        rxcpp::subjects::subject<Sample> ManualManagement$;
        void Finish(uint64_t operation, VpnManagementConnectionStatus fallback, bool success);
    };
}

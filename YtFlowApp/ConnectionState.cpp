#include "pch.h"
#include "ConnectionState.h"
#include <cwctype>
#include <winrt/Windows.Networking.Connectivity.h>
#include <ytflow_core.h>

#include <Rx.h>
#include <WinrtScheduler.h>

using namespace std::chrono_literals;

namespace winrt::YtFlowApp::implementation
{
    std::optional<ConnectionState> ConnectionState::Instance = {std::nullopt};

    hstring StatusToString(VpnManagementConnectionStatus status)
    {
        switch (status)
        {
        case VpnManagementConnectionStatus::Connected:
            return L"已连接";
        case VpnManagementConnectionStatus::Disconnected:
            return L"未连接";
        case VpnManagementConnectionStatus::Connecting:
            return L"正在连接";
        case VpnManagementConnectionStatus::Disconnecting:
            return L"正在断开";
        }
        return L"未知";
    }

    ConnectionState::ConnectionState(VpnPlugInProfile profile) : m_profile(profile)
    {
        auto const focus${ObserveApplicationLeavingBackground()};
        auto const unfocus${ObserveApplicationEnteredBackground()};

        // Read the OS status on the same dispatcher as management requests.
        // An old OS sample must never reopen RPC during DisconnectProfileAsync.
        ConnectStatusChange$ = ManualManagement$.get_observable()
            .merge(focus$.start_with(true).flat_map([this, unfocus$](bool) {
                return rxcpp::observable<>::interval(1s, rxcpp::observe_on_event_loop())
                    .observe_on(ObserveOnDispatcher())
                    .filter([this](auto) { return !m_changing; })
                    .map([this](auto) -> std::optional<VpnManagementConnectionStatus> {
                        try { return m_profile.ConnectionStatus(); }
                        catch (...) { return std::nullopt; }
                    })
                    .filter([](auto const &state) { return state.has_value(); })
                    .map([](auto const &state) { return *state; })
                    .take_until(unfocus$);
            }))
            .distinct_until_changed()
            .subscribe_on(ObserveOnDispatcher())
            .publish()
            .ref_count();
    }

    IAsyncOperation<VpnPlugInProfile> ConnectionState::GetInstalledVpnProfile()
    {
        const auto &profiles = co_await Agent.GetProfilesAsync();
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

    void ConnectionState::Finish(uint64_t operation, VpnManagementConnectionStatus state, bool success)
    {
        if (operation != m_operation) return;
        m_changing = false;
        if (!success)
        {
            try { state = m_profile.ConnectionStatus(); } catch (...) {}
        }
        ManualManagement$.get_subscriber().on_next(state);
    }

    IAsyncOperation<VpnManagementErrorStatus> ConnectionState::Connect()
    {
        using State = VpnManagementConnectionStatus;
        auto const operation = ++m_operation;
        m_changing = true;
        ManualManagement$.get_subscriber().on_next(State::Connecting);
        try
        {
            auto cancel = co_await get_cancellation_token();
            cancel.enable_propagation();
            auto result = co_await Agent.ConnectProfileAsync(m_profile);
            bool const ok = result == VpnManagementErrorStatus::Ok;
            Finish(operation, ok ? State::Connected : State::Disconnected, ok);
            co_return result;
        }
        catch (...)
        {
            Finish(operation, State::Disconnected, false);
            throw;
        }
    }
    IAsyncOperation<VpnManagementErrorStatus> ConnectionState::Disconnect()
    {
        using State = VpnManagementConnectionStatus;
        auto const operation = ++m_operation;
        m_changing = true;
        ManualManagement$.get_subscriber().on_next(State::Disconnecting);
        try
        {
            auto cancel = co_await get_cancellation_token();
            cancel.enable_propagation();
            auto result = co_await Agent.DisconnectProfileAsync(m_profile);
            bool const ok = result == VpnManagementErrorStatus::Ok;
            Finish(operation, ok ? State::Disconnected : State::Connected, ok);
            co_return result;
        }
        catch (...)
        {
            Finish(operation, State::Connected, false);
            throw;
        }
    }
}

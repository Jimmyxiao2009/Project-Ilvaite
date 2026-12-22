#pragma once

#include "HomePage.g.h"

#include <rxcpp/rx.hpp>

#include "CoreRpc.h"
#include <optional>
#include "PhoneSession.h"
#include "PhoneStatus.h"

namespace winrt::YtFlowApp::implementation
{
    constexpr wchar_t YTFLOW_CORE_ERROR_LOAD[23] = L"YTFLOW_CORE_ERROR_LOAD";
    struct HomePage : HomePageT<HomePage>
    {
        struct WidgetHandle
        {
            weak_ref<IHomeWidget> widget;
            std::shared_ptr<std::vector<uint8_t>> info;
        };

        using RequestSender =
            std::function<concurrency::task<std::vector<uint8_t>>(std::string_view, std::vector<uint8_t>)>;

        HomePage();

        void RetryHome_Click(IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void OnNavigatedTo(Windows::UI::Xaml::Navigation::NavigationEventArgs const &args);
        void OnNavigatedFrom(Windows::UI::Xaml::Navigation::NavigationEventArgs const &args);
        static Windows::Foundation::IAsyncAction EnsureDatabase();

        void OnConnectRequested(Windows::Foundation::IInspectable const &sender,
                                YtFlowApp::HomeProfileControl const &control);
        void OnEditRequested(Windows::Foundation::IInspectable const &sender,
                             YtFlowApp::HomeProfileControl const &control);
        fire_and_forget OnExportRequested(Windows::Foundation::IInspectable const &sender,
                                          YtFlowApp::HomeProfileControl const &e);
        fire_and_forget OnDeleteRequested(Windows::Foundation::IInspectable const &sender,
                                          YtFlowApp::HomeProfileControl const &control);
        void ConnectCancelButton_Click(Windows::Foundation::IInspectable const &sender,
                                       Windows::UI::Xaml::RoutedEventArgs const &e);
        void DisconnectButton_Click(Windows::Foundation::IInspectable const &sender,
                                    Windows::UI::Xaml::RoutedEventArgs const &e);
        void NodeShortcut_Click(IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void RouteShortcut_Click(IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        bool BackToOverview();
        void OpenNodes_Click(Windows::Foundation::IInspectable const &, Windows::UI::Xaml::RoutedEventArgs const &);
        void CreateProfileButton_Click(Windows::Foundation::IInspectable const &sender,
                                       Windows::UI::Xaml::RoutedEventArgs const &e);
        fire_and_forget ImportProfileButton_Click(Windows::Foundation::IInspectable const &sender,
                                       Windows::UI::Xaml::RoutedEventArgs const &e);

        Collections::IObservableVector<YtFlowApp::ProfileModel> Profiles() const;
        RequestSender MakeRequestSender(uint32_t pluginId);

      private:
        static inline Windows::Storage::ApplicationData appData{Windows::Storage::ApplicationData::Current()};

        PhoneUi::Home m_home;
        fire_and_forget ManageVpn(std::optional<uint32_t> profileId);
        void RenderHome();
        void TryOpenCore();
        void CoreUnavailable();

        uint32_t m_hintVersion{};
        fire_and_forget LoadRouteHint();
        fire_and_forget LoadHome();
        fire_and_forget CheckStartupDelay(uint64_t navigation);
        void StartupMessage(hstring const &message, bool retry);
        void ClearWidgets();
        void SubscribeRefreshPluginStatus();
        std::optional<WidgetHandle> CreateWidgetHandle(RpcPluginInfo const &info);

        rxcpp::composite_subscription m_homeResume;
        rxcpp::composite_subscription m_refreshPluginStatus$;
        void StopRpc();
        void ResetRpc();
        void TickRpc();
        fire_and_forget PollRpc();
        Windows::UI::Xaml::DispatcherTimer m_pollTimer{nullptr};
        PhoneUi::Session m_session;
        uint64_t m_navigation{};
        std::shared_ptr<std::map<uint32_t, uint32_t>> m_hashes;
        std::map<uint32_t, WidgetHandle> m_widgets;
        Collections::IObservableVector<YtFlowApp::ProfileModel> m_profiles{nullptr};
        IAsyncOperation<Windows::Networking::Vpn::VpnManagementErrorStatus> m_vpnTask{nullptr};
        std::shared_ptr<CoreRpc> m_rpc;
        bool isDialogShown{false};
    };
}

namespace winrt::YtFlowApp::factory_implementation
{
    struct HomePage : HomePageT<HomePage, implementation::HomePage>
    {
    };
}
